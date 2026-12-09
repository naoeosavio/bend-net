# lib (fetch_resp): the response lane keeps the body as a rope (no join)
# and still answers status, headers and the exact bytes when flattened. The
# server is the buffered H1 handler on an ephemeral port; the client calls
# fetch_resp and checks the three things the response must carry.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def body() -> String:
  "hello rope"

def echo(req: HTTP.Request) -> HTTP1.H1Resp:
  match req:
    case HTTP.Request{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("hello rope"))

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

def score(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>) -> U32:
  match r:
    case Fail{e}:
      match e:
        case (code, msg):
          0
    case Done{+resp}:
      +ok_status = b2u(U32.is_eq(HTTP1.x_h1.resp_status(resp), 200))
      +ok_len = b2u(U32.is_eq(HTTP1.x_h1.resp_len(resp), 10))
      +ok_flat = HTTP.x_eq(HTTP1.x_h1.resp_flat(resp), HTTP.x_str_bytes("hello rope"))
      (ok_status * 100 + ok_len * 10 + ok_flat : U32)

def main_go(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on(~echo, l))
    r : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- HTTP1.fetch_response("http://127.0.0.1:" ++ U32.show(port) ++ "/rope")
    +total : U32 = score(r)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 19730)
    main_go(b)

#|111
