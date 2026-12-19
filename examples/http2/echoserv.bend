# HTTPX echo server for node interop (manual only — not in check.sh).
# Serves HTTP2.server.concurrent forever on an ephemeral port (printed
# to stdout for the peer script). No H2 import: pure mini-H2 server.
# Usage: bend examples/http2/httpx_echoserv.bend -o /tmp/opencode/httpx_echoserv
#        /tmp/opencode/httpx_echoserv   # prints PORT, serves until killed
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

law server:
  for l: Listener
  IO(Unit)

def server(l):
  HTTP2.server.concurrent(~echo, l, "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")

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

# Base's TCP.listen fixes the accept queue at 16, so a burst of more
# dials than that makes the kernel drop the excess SYNs and every dropped
# dial waits out the TCP retry (~1s, measured in TASK-041). This server
# is dialed by peers that can arrive together, so it listens with the
# package's depth instead.
law listen_deep:
  for port: U32
  IO(Result<&1, &1, (U32 & String), Listener>)

def listen_deep(port):
  TCP.listen_backlog(port, TCP.LISTEN_BACKLOG())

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
        r : Result<&1, &1, (U32 & String), Listener> <- listen_deep(port)
        listen_retry(port, r, rest)

law main_go:
  for b: Listener & U32
  IO(Unit)

def main_go(b):
  (l, port) = b
  do IO<Unit>:
    w : Unit <- IO.print(U32.show(port))
    server(l)

law main:
  IO(Unit)

def main():
  do IO<Unit>:
    b : Listener & U32 <- listen_any(32n, 19892)
    main_go(b)
