# io (client_stream_packed): the packed client stream lane reads
# Content-Length bodies as packed words. Two fetches against the
# buffered server: a counting handler (never touches the words) and
# a materializing handler (unpacks every event and cancels on a
# length mismatch). Golden 111.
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

def echo(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("hello rope"))

def h_count(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, buf, len, fin}:
      HTTP1.H1CliContinue{}

def h_pick(ok: Bool) -> HTTP1.H1CliOut:
  match ok:
    case True{}:
      HTTP1.H1CliContinue{}
    case False{}:
      HTTP1.H1CliCancel{}

def h_unpack_ok(+len: U32, +buf: List<&2, U32>) -> Bool:
  U32.is_eq(HTTP.x_len32(HTTP.x_unpack32(len, buf)), len)

def h_unpack(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, buf, len, fin}:
      h_pick(h_unpack_ok(len, buf))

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

def total_of(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{tc}:
      match tc:
        case (t, c):
          t

def score_count(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{tc}:
      match tc:
        case (t, c):
          (b2u(U32.is_eq(t, 10)) * 100 + b2u(U32.is_ge(c, 1)) * 10 : U32)

def main_go(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on(~echo, l))
    r1 : Result<&1, &1, U32 & String, U32 & U32> <- HTTP1.client.stream.once(~h_count, "127.0.0.1", port, HTTP1.H1Req{"GET", "/rope", Nil{}, HTTP.body_flat(Nil{})}, True{})
    r2 : Result<&1, &1, U32 & String, U32 & U32> <- HTTP1.client.stream.once(~h_unpack, "127.0.0.1", port, HTTP1.H1Req{"GET", "/rope", Nil{}, HTTP.body_flat(Nil{})}, True{})
    +total : U32 = (score_count(r1) + b2u(U32.is_eq(total_of(r2), 10)) : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 20650)
    main_go(b)

#|111
