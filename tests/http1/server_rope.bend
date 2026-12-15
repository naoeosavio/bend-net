# io (server_rope): the buffered server lane hands the request body
# over as a rope of packed leaves (H1Req), with no flatten pass. The
# handler echoes the rope flattened once, and the client checks
# status, length and exact bytes. Golden 111.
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

def echo_rope(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.x_rope_cat(body))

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
        r : Result<&1, &1, U32 & String, Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

def score(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>) -> U32:
  match r:
    case Fail{e}:
      match e:
        case (code, msg):
          0
    case Done{+resp}:
      +ok_status = b2u(U32.is_eq(HTTP1.x_h1.resp_status(resp), 200))
      +ok_len = b2u(U32.is_eq(HTTP1.x_h1.resp_len(resp), 5))
      +ok_flat = HTTP.x_eq(HTTP1.x_h1.resp_flat(resp), HTTP.x_str_bytes("hello"))
      (ok_status * 100 + ok_len * 10 + ok_flat : U32)

def main_go(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on_rope(~echo_rope, l))
    r : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- HTTP1.client.once("127.0.0.1", port, HTTP.Request{"POST", "/rope", Nil{}, HTTP.x_str_bytes("hello")})
    +total : U32 = score(r)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 20640)
    main_go(b)

#|111
