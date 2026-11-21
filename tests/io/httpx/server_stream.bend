# lib (lib_httpx_server_stream): streaming upload against HTTPX.server.stream.
# Server streams SrvReqHead/SrvReqData to a pure per-chunk-cap handler (cap 3):
# Head -> Continue; Data chunk>3 -> RespondEarly 413 (drop, free, skip
# rest via stray-skip); Data <=3 with fin -> RespondEarly echo 200.
# Client is mini keep-alive: one client.request per request (sids 1, 3), no
# http2 import, fast check: POST "hi" (2B, echo 200) then POST "hello"
# (5B>3, early 413), then the caller closes. Golden 2 (1+1). Multi-chunk
# skip-rest (20KB, 2 DATA, second skipped) is the same stray-skip path with
# rest.
import Base
import ../../../lib/tls.bend as TLS
import ../../../lib/httpx.bend as HTTPX
import ../../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def cap() -> U32:
  3

def over_cap(+chunk: List<&2, U32>) -> Bool:
  U32.is_gt(HTTP.x_len32(chunk), cap())

def h_data_go(is_over: Bool, +chunk: List<&2, U32>) -> HTTP.SrvOut:
  match is_over:
    case True{}:
      HTTP.RespondEarly{HTTP.Response{413, Nil{}, Nil{}}}
    case False{}:
      HTTP.RespondEarly{HTTP.Response{200, Nil{}, chunk}}

def h(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  match ev:
    case HTTP.SrvReqHead{slot, head}:
      HTTP.Continue{}
    case HTTP.SrvReqData{slot, +chunk, fin}:
      h_data_go(over_cap(chunk), chunk)

def score_echo(r: Result<&1, &1, U32 & String, HTTP.Response>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP.Response{+status, +headers, +body}:
          b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hi")), 1)))

def score_early(r: Result<&1, &1, U32 & String, HTTP.Response>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP.Response{+status, +headers, +body}:
          b2u(U32.is_eq(status, 413))

def req2(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +s1: U32) -> IO(U32):
  (sock2, r2, st2) = got
  do IO<U32>:
    +s12 : U32 = (s1 + score_early(r2) : U32)
    x : Unit <- TLS.tls_close(sock2)
    IO.pure(U32, s12)

def req1(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +port: U32) -> IO(U32):
  (sock1, r1, st1) = got
  do IO<U32>:
    +s1 : U32 = score_echo(r1)
    got2 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTPX.client.request(sock1, st1, "127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.x_str_bytes("hello")})
    req2(got2, s1)

def go_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +port: U32) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock0, st0) = value
      do IO<U32>:
        got1 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTPX.client.request(sock0, st0, "127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.x_str_bytes("hi")})
        req1(got1, port)

def client(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTPX.client.connect_insecure("127.0.0.1", port)
    go_conn(conn, port)

law server_side:
  for l: Listener
  IO(String)

def server_side(l):
  do IO<String>:
    x : Unit <- HTTPX.server.stream(~h, l, "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")
    return "up"

law listen_retry:
  for port: U32
  for r: Result<&1, &1, (U32 & String), Listener>
  for rest: IO(Listener & U32)
  IO(Listener & U32)

def listen_retry(port, r, rest):
  match r:
    case Done{l}:
      IO.pure(Listener & U32, (l, port))
    case Fail{e}:
      rest

law listen_any:
  for tries: Nat
  for +port: U32
  IO(Listener & U32)

def listen_any(tries, port):
  match tries:
    case 0n:
      IO.die(Listener & U32, 1, "no free tcp port")
    case 1n+t:
      rest = listen_any(t, (port + 1 : U32))
      do IO<Listener & U32>:
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

law main_go:
  for b: Listener & U32
  IO(U32)

def main_go(b):
  (l, port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +a : U32 <- client(port)
    w : Unit <- IO.print(U32.show(a))
    z : Unit <- IO.die(Unit, 0, "")
    return a

law main:
  IO(U32)

def main():
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18440)
    main_go(b)

#|2
