# io (stray_data): a DATA frame of a stream that was never opened
# is a connection error (RFC 9113 section 5.1).
#
# The server is HTTP2.server.concurrent with an echo handler. The peer
# sends, in order: HEADERS(1, no END_STREAM), DATA(3, END_STREAM) -- a
# stream that was never opened -- and DATA(1, END_STREAM). The server
# must answer GOAWAY with code PROTOCOL_ERROR (last-stream-id 0) and
# close: a frame above the last stream id is on an idle stream, which
# can never be answered. This supersedes the task-062 tolerance pin for
# never-opened streams (the facade answered them with credit and kept
# reading); the lane is strict on purpose, like dispatch s2 and the
# h2spec 5.1 run. Discarded bodies of ANSWERED streams are still
# credited and kept alive -- that half is pinned by early.bend.
#
# Score: the GOAWAY plus the close, golden 2.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT() -> U32:
  18548

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

# The stray stream and its five bytes, then the real one.
def STRAY_SID() -> U32:
  3

def REAL_SID() -> U32:
  1

def STRAY_LEN() -> U32:
  5

# Acc bits: the GOAWAY, the close.
def ACC_GOAWAY() -> U32:
  1

def ACC_CLOSE() -> U32:
  2

# Frames the peer reads before it gives up.
def FUEL() -> Nat:
  16n

def hello() -> String:
  "hello"

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# A send becomes the seed of the read loop: a failed write keeps the code.
def sent_seed(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s, r) = m
  match r:
    case Fail{(code, msg)}:
      (s, HTTP.GotErr{code, msg})
    case Done{u}:
      (s, HTTP.GotErr{0, "next"})

def acc_full() -> U32:
  (ACC_GOAWAY() + ACC_CLOSE() : U32)

def is_full(+acc: U32) -> Bool:
  U32.is_eq(U32.and(acc, acc_full()), acc_full())

# The phase after a frame: 2 stops, 0 reads on.
def next_phase(is_done: Bool) -> U32:
  match is_done:
    case True{}:
      2
    case False{}:
      0

# One point per bit: the GOAWAY and the close, whatever repeats them.
def score_of(+acc: U32) -> U32:
  U32.add(b2u(U32.is_eq(U32.and(acc, ACC_GOAWAY()), ACC_GOAWAY())), b2u(U32.is_eq(U32.and(acc, ACC_CLOSE()), ACC_CLOSE())))

# GOAWAY with last-stream-id 0 and code PROTOCOL_ERROR: the lane's
# answer to a frame on an idle stream.
def goaway_ok(+sid: U32, +payload: List<&2, U32>) -> U32:
  U32.mul(b2u(U32.is_eq(sid, 0)), U32.mul(b2u(U32.is_eq(HTTP.x_len32(payload), 8)), U32.mul(b2u(U32.is_eq(HTTP2.x_be32_rd(payload), 0)), b2u(U32.is_eq(HTTP2.x_be32_rd(HTTP.x_drop32(4, payload)), 1)))))

def acc_add(+acc: U32, +typ: U32, +sid: U32, +payload: List<&2, U32>) -> U32:
  match typ:
    case 7:
      (acc + goaway_ok(sid, payload) : U32)
    case _:
      acc

def stop_at(got: Socket & HTTP.Got, +acc: U32) -> Socket & U32:
  (s, g) = got
  (s, score_of(acc))

def peer_read(fuel: Nat, ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +acc: U32) ->
  IO(Socket & U32):
  match fuel:
    case 0n:
      IO.pure(Socket & U32, stop_at(got, acc))
    case 1n+p:
      match ph:
        case 0:
          (s0, g0) = got
          do IO<Socket & U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
            peer_read(p, 1, got2, buf, acc)
        case 1:
          (s1, g1) = got
          match g1:
            case HTTP.GotErr{code, msg}:
              IO.pure(Socket & U32, stop_at(got, U32.or(acc, ACC_CLOSE())))
            case HTTP.GotOk{+frame, +buf2}:
              match frame:
                case HTTP.Frame{+typ, +flags, +sid,+flen, +payload}:
                  +acc2 : U32 = U32.or(acc, acc_add(acc, typ, sid, payload))
                  peer_read(p, next_phase(is_full(acc2)), (s1, HTTP.GotOk{frame, buf2}), buf2, acc2)
        case _:
          (s9, g9) = got
          IO.pure(Socket & U32, stop_at(got, acc))

def peer_done(m: Socket & U32) -> IO(U32):
  (s, +score) = m
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    return score

def peer_go(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      peer_done((s, 0))
    case Done{u}:
      do IO<U32>:
        got : Socket & HTTP.Got <- HTTP2.x_read_frame(s, Nil{})
        res : Socket & U32 <- peer_read(FUEL(), 1, got, Nil{}, 0)
        peer_done(res)

# The real stream's body, after the stray frame was answered with credit.
def real_sent(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      peer_go((s, Done{Unit{}}))
    case Done{u}:
      do IO<U32>:
        body : List<&2, U32> = HTTP.x_str_bytes(hello())
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          HTTP2.x_send_frame(s, HTTP2.x_t_data(), HTTP2.x_f_end_stream(), REAL_SID(), body)
        peer_go(sent)

def stray_sent(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      real_sent((s, Done{Unit{}}))
    case Done{u}:
      do IO<U32>:
        body : List<&2, U32> = HTTP.x_str_bytes(hello())
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          HTTP2.x_send_frame(s, HTTP2.x_t_data(), HTTP2.x_f_end_stream(), STRAY_SID(), body)
        real_sent(sent)

def peer_start(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), PORT(), "GET", "/stray", Nil{})
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), REAL_SID(), head)
    stray_sent(sent)

def peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      peer_start(sock)

def peer(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    peer_conn(conn)

def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

def server(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~echo, l, CERT(), KEY())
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

def run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server(l))
    +score : U32 <- peer(port)
    return score

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, PORT())
    +total : U32 <- run(b)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|2
