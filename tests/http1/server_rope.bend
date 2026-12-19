# io (server_rope): the buffered server lane hands the request body
# over as a rope of packed leaves (H1Req), with no flatten pass. Four
# forms are covered: on_rope, once_rope, once_rope_secure and the
# callers-own-transport collect.on.conn. Each handler echoes the body
# and the client checks status, length and exact bytes. Golden 444.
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

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def echo_rope(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.x_rope_cat(body))

def echo_req(req: HTTP.Request) -> HTTP1.H1Resp:
  match req:
    case HTTP.Request{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.body_bytes(body))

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

def collect_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TCP.accept(l)
    l2 : Listener <- HTTP1.server.on.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~echo_req, m)
    return Unit{}

def post_hello(port: U32) -> IO(Result<&1, &1, U32 & String, HTTP1.H1Resp>):
  HTTP1.client.once("127.0.0.1", port, HTTP.Request{"POST", "/rope", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})

def post_hello_insecure(port: U32) -> IO(Result<&1, &1, U32 & String, HTTP1.H1Resp>):
  HTTP1.client.once_insecure("127.0.0.1", port, HTTP.Request{"POST", "/rope", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})

def main_go(b1: Listener & U32, b2: Listener & U32, b3: Listener & U32, b4: Listener & U32) -> IO(U32):
  (l1, p1) = b1
  (l2, p2) = b2
  (l3, p3) = b3
  (l4, p4) = b4
  do IO<U32>:
    c1 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on_rope(~echo_rope, l1))
    r1 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello(p1)
    c2 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once_rope(~echo_rope, l2))
    r2 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello(p2)
    c3 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once_rope_secure(~echo_rope, l3, CERT(), KEY()))
    r3 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello_insecure(p3)
    c4 : Chan(Unit) <- IO.fork(Unit, collect_side(l4))
    r4 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello(p4)
    +total : U32 = (score(r1) + score(r2) + score(r3) + score(r4) : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, 20640)
    b2 : Listener & U32 <- listen_any(32n, 20641)
    b3 : Listener & U32 <- listen_any(32n, 20642)
    b4 : Listener & U32 <- listen_any(32n, 20643)
    main_go(b1, b2, b3, b4)

#|444
