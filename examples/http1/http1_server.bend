# H1-only TLS server on one port (manual interop driver).
# Port of examples/httpx/httpx_http1_server.bend without the ALPN split:
# HTTP1.server.on_secure speaks HTTP/1.1 over TLS only, and feeds the
# same echo handler. Listens 127.0.0.1:19895 with the test PEMs; echoes
# request bodies.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def echo(request: HTTP.Request) -> HTTP1.H1Resp:
  match request:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      HTTP1.resp(200, Nil{}, body)

def serve(listener: Listener) -> IO(Unit):
  do IO<Unit>:
    result : Unit <- HTTP1.server.on_secure(~echo, listener,
      "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")
    return result

def main_result(
  result: Result<&1, &1, (U32 & String), Listener>) -> IO(Unit):
  match result:
    case Fail{e}:
      IO.die(Unit, 1, "listen failed")
    case Done{listener}:
      do IO<Unit>:
        output : Unit <- IO.print("LISTEN 19895")
        serve(listener)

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

def main() -> IO(Unit):
  do IO<Unit>:
    result : Result<&1, &1, (U32 & String), Listener> <- listen_deep(19895)
    main_result(result)
