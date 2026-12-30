# lib (client_stream): streaming download over plaintext H1.
# Server is the one-shot HTTP1.server.on echo; client is
# HTTP1.client.stream.once POST "hello" with a pure Continue handler
# (no body accumulation, O(1) per chunk). Golden 10 iff total bytes 5,
# plus 1 iff a cancel-on-head handler reports Fail 8 (close, no RST on
# this lane) — 11 total.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

law b2u:
  for b: Bool
  U32

def b2u(b):
  match b:
    case True{}:
      1
    case False{}:
      0

law h_all:
  for ev: HTTP1.H1CliEv
  HTTP1.H1CliOut

def h_all(ev):
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliContinue{}

law h_cancel:
  for ev: HTTP1.H1CliEv
  HTTP1.H1CliOut

def h_cancel(ev):
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliCancel{}
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliCancel{}

law score_stream:
  for r: Result<&1, &1, (U32 & String), (U32 & U32)>
  U32

def score_stream(r):
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      (total, chunks) = counts
      b2u(U32.is_eq(total, 5))

law score_cancel:
  for r: Result<&1, &1, (U32 & String), (U32 & U32)>
  U32

def score_cancel(r):
  match r:
    case Fail{e}:
      (code, msg) = e
      b2u(U32.is_eq(code, 8))
    case Done{counts}:
      0

law echo_service:
  for req: HTTP1.H1Req
  HTTP1.H1Resp

def echo_service(req):
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.body_bytes(body))

law client:
  for +port: U32
  IO(U32)

def client(port):
  do IO<U32>:
    r1 : Result<&1, &1, (U32 & String), (U32 & U32)> <- HTTP1.client.stream.once(~h_all, "127.0.0.1", port, HTTP1.H1Req{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))}, False{})
    r2 : Result<&1, &1, (U32 & String), (U32 & U32)> <- HTTP1.client.stream.once(~h_cancel, "127.0.0.1", port, HTTP1.H1Req{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))}, False{})
    +total : U32 = (score_stream(r1) * 10 + score_cancel(r2) : U32)
    IO.pure(U32, total)

law server_side:
  for l: Listener
  IO(String)

def server_side(l):
  do IO<String>:
    x : Unit <- HTTP1.server.on(~echo_service, l)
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
    b : Listener & U32 <- listen_any(32n, 19741)
    main_go(b)

#|11
