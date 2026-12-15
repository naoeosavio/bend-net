# io (server_stream_packed): the packed server stream lane hands
# the handler words plus the byte length per event. The handler
# unpacks each event to verify it, sums the lengths along `rev`,
# and answers the sum as the body. Golden 111.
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

def sum32_go(+xs: List<&2, U32>, +acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      sum32_go(t, (acc + h : U32))

def sum32(+xs: List<&2, U32>) -> U32:
  sum32_go(xs, 0)

def h_unpack_ok(+len: U32, +buf: List<&2, U32>) -> Bool:
  U32.is_eq(HTTP.x_len32(HTTP.x_unpack32(len, buf)), len)

def h_pick(ok: Bool, +rev: List<&2, U32>, +len: U32) -> HTTP1.H1SrvOut:
  match ok:
    case True{}:
      HTTP1.H1Continue{len <> rev}
    case False{}:
      HTTP1.H1Cancel{}

def h_count(ev: HTTP1.H1SrvEv) -> HTTP1.H1SrvOut:
  match ev:
    case HTTP1.H1ReqHead{head}:
      HTTP1.H1Continue{Nil{}}
    case HTTP1.H1ReqData{+buf, +len, fin, +rev}:
      match fin:
        case True{}:
          HTTP1.H1Respond{HTTP1.resp(200, Nil{}, HTTP.x_utf8_encode(U32.show((sum32(rev) + len : U32))))}
        case False{}:
          h_pick(h_unpack_ok(len, buf), rev, len)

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
      +ok_len = b2u(U32.is_eq(HTTP1.x_h1.resp_len(resp), 1))
      +ok_flat = HTTP.x_eq(HTTP1.x_h1.resp_flat(resp), HTTP.x_str_bytes("5"))
      (ok_status * 100 + ok_len * 10 + ok_flat : U32)

def main_go(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, HTTP1.server.stream.once(~h_count, l, True{}))
    r : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- HTTP1.client.once("127.0.0.1", port, HTTP.Request{"POST", "/up", Nil{}, HTTP.x_str_bytes("hello")})
    +total : U32 = score(r)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 20651)
    main_go(b)

#|111
