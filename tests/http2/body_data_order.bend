# io (body_data_order): the H2 buffered server receives three DATA frames
# with distinct payloads and the handler reads body_bytes. The echoed
# response body must be "abcdefghi". Golden 1.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def want() -> List<&2, U32>:
  HTTP.x_str_bytes("abcdefghi")

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# Buffered handler: echo the body read through body_bytes.
def buf_h(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

def blk() -> List<&2, U32>:
  HTTP2.client.req.block(HOST(), 0, "POST", "/echo", Nil{})

# HEADERS opens stream 1. Three DATA frames carry abc, def and ghi.
def wire() -> List<&2, U32>:
  List.append(&2, U32,
    HTTP2.x_frame_write(HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, blk()),
    List.append(&2, U32,
      HTTP2.x_frame_write(HTTP2.x_t_data(), 0, 1, HTTP.x_str_bytes("abc")),
      List.append(&2, U32,
        HTTP2.x_frame_write(HTTP2.x_t_data(), 0, 1, HTTP.x_str_bytes("def")),
        HTTP2.x_frame_write(HTTP2.x_t_data(), HTTP2.x_f_end_stream(), 1, HTTP.x_str_bytes("ghi")))))

def acked(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s2, r) = sent
  match r:
    case Fail{e}:
      (s2, HTTP.GotErr{616, "tls io"})
    case Done{u}:
      (s2, HTTP.GotErr{0, "next"})

def data_ok(+flags: U32, +payload: List<&2, U32>) -> U32:
  +ok = U32.is_eq(HTTP.x_eq(payload, want()), 1)
  b2u(Bool.and(ok, U32.is_eq(flags, HTTP2.x_f_end_stream())))

# Read until the DATA response. SETTINGS gets an ACK; HEADERS and other
# frames are skipped.
@unsafe
def collect(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +score: U32) -> IO(U32):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        collect(1, got2, buf, score)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          do IO<U32>:
            x : Unit <- TLS.tls_close(s1)
            IO.pure(U32, score)
        case HTTP.GotOk{+frame, +buf1}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
              dispatch(typ, flags, (s1, HTTP.GotOk{frame, buf1}), buf1, payload, score)
    case _:
      (s9, g9) = got
      do IO<U32>:
        x : Unit <- TLS.tls_close(s9)
        IO.pure(U32, score)

def dispatch(+typ: U32, +flags: U32, got: Socket & HTTP.Got,
  +buf: List<&2, U32>, +payload: List<&2, U32>, +score: U32) -> IO(U32):
  match typ:
    case 0:
      (s2, g2) = got
      +hit : U32 = data_ok(flags, payload)
      do IO<U32>:
        x : Unit <- TLS.tls_close(s2)
        IO.pure(U32, (score + hit : U32))
    case 4:
      match flags:
        case 1:
          collect(0, got, buf, score)
        case _:
          (s4, g4) = got
          do IO<U32>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s4, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})
            collect(0, acked(sent), buf, score)
    case _:
      collect(0, got, buf, score)

def sent_go(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = sent
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- TLS.tls_close(s)
        IO.pure(U32, 0)
    case Done{u}:
      do IO<U32>:
        got : Socket & HTTP.Got <- HTTP2.x_read_frame(s, Nil{})
        collect(1, got, Nil{}, 0)

def client_fire(sock: Socket, +wire: List<&2, U32>) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(sock, wire)
    sent_go(sent)

def client_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +wire: List<&2, U32>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      client_fire(sock, wire)

def client(+port: U32, +wire: List<&2, U32>) -> IO(U32):
  do IO<U32>:
    c : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    client_conn(c, wire)

def server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.once(~buf_h, l, CERT(), KEY())
    return "up"

def listen_retry(port: U32, r: Result<&1, &1, (U32 & String), Listener>, rest: IO(Listener & U32)) -> IO(Listener & U32):
  match r:
    case Done{l}:
      IO.pure(Listener & U32, (l, port))
    case Fail{e}:
      rest

def listen_any(tries: Nat, +port: U32) -> IO(Listener & U32):
  match tries:
    case 0n:
      IO.die(Listener & U32, 1, "no free tcp port")
    case 1n+t:
      rest = listen_any(t, (port + 1 : U32))
      do IO<Listener & U32>:
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

def run_bound(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +score : U32 <- client(port, wire())
    w : Unit <- IO.print(U32.show(score))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, score)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18930)
    run_bound(b)

#|1
