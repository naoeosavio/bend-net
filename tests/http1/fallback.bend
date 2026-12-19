# lib (fallback): H1 fallback of the dual client (Phase 11).
# Server is HTTP1.server.on_secure (offer http/1.1 only, echo); client is the
# regular HTTP1.client.once_insecure (offers h2+http/1.1, negotiates
# http/1.1, transparently takes the x_h1 lane). Golden 1 iff status 200
# and body echoes "hello".
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def echo(req: HTTP.Request) -> HTTP1.H1Resp:
  match req:
    case HTTP.Request{+method, +path, +headers, +body}:
      HTTP1.resp(200, Nil{}, HTTP.body_bytes(body))

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def client_score_body(+status: U32, +body: List<&2, U32>) -> U32:
  b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello")), 1)))

def client_score_resp(resp: HTTP1.H1Resp) -> U32:
  match resp:
    case HTTP1.H1Resp{+status, +headers, +body}:
      client_score_body(status, HTTP.x_rope_cat(body))

def client_score(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      client_score_resp(resp)

def client(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- HTTP1.client.once_insecure("127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})
    IO.pure(U32, client_score(r))

law server_side:
  for l: Listener
  IO(String)

def server_side(l):
  do IO<String>:
    x : Unit <- HTTP1.server.on_secure(~echo, l, "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")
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
    +total : U32 = (a : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

law main:
  IO(U32)

def main():
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18440)
    main_go(b)

#|1
