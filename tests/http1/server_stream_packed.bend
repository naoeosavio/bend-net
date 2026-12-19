# io (server_stream_packed): the packed server stream lane hands
# the handler words plus the byte length per event. The handler
# unpacks each event, rebuilds the body in order and echoes it.
# Four forms share the same exact-bytes check: once, once_secure,
# on and on_secure over TCP and TLS. Golden 123321.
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

def h_echo(ev: HTTP1.H1SrvEv) -> HTTP1.H1SrvOut:
  match ev:
    case HTTP1.H1ReqHead{head}:
      HTTP1.H1Continue{Nil{}}
    case HTTP1.H1ReqData{+head, +buf, +len, packed, fin, +rev}:
      match fin:
        case True{}:
          HTTP1.H1Respond{HTTP1.resp(200, Nil{},
            HTTP.x_rope_cat(HTTP1.x_h1.stream_rev_push(packed, buf, len, rev)))}
        case False{}:
          HTTP1.H1Continue{HTTP1.x_h1.stream_rev_push(packed, buf, len, rev)}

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
      +ok_len = b2u(U32.is_eq(HTTP1.x_h1.resp_len(resp), 5))
      +ok_flat = HTTP.x_eq(HTTP1.x_h1.resp_flat(resp), HTTP.x_str_bytes("hello"))
      (ok_status * 100 + ok_len * 10 + ok_flat : U32)

def post_hello(port: U32) -> IO(Result<&1, &1, U32 & String, HTTP1.H1Resp>):
  HTTP1.client.once("127.0.0.1", port, HTTP.Request{"POST", "/up", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})

def post_hello_insecure(port: U32) -> IO(Result<&1, &1, U32 & String, HTTP1.H1Resp>):
  HTTP1.client.once_insecure("127.0.0.1", port, HTTP.Request{"POST", "/up", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})

def main_go(b1: Listener & U32, b2: Listener & U32, b3: Listener & U32, b4: Listener & U32) -> IO(U32):
  (l1, p1) = b1
  (l2, p2) = b2
  (l3, p3) = b3
  (l4, p4) = b4
  do IO<U32>:
    c1 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.stream.once(~h_echo, l1, True{}))
    r1 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello(p1)
    c2 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.stream.once_secure(~h_echo, l2, CERT(), KEY(), True{}))
    r2 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello_insecure(p2)
    c3 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.stream.on(~h_echo, l3, True{}))
    r3 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello(p3)
    c4 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.stream.on_secure(~h_echo, l4, CERT(), KEY(), True{}))
    r4 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post_hello_insecure(p4)
    +s1 : U32 = score(r1)
    +s2 : U32 = score(r2)
    +s3 : U32 = score(r3)
    +s4 : U32 = score(r4)
    +total : U32 = (s1 * 1000 + s2 * 100 + s3 * 10 + s4 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, 20651)
    b2 : Listener & U32 <- listen_any(32n, 20652)
    b3 : Listener & U32 <- listen_any(32n, 20653)
    b4 : Listener & U32 <- listen_any(32n, 20654)
    main_go(b1, b2, b3, b4)

#|123321
