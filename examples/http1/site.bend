# The library's own site, plaintext H1 only (manual only).
# Port of the plain lane of examples/httpx/httpx_site.bend:
# http://127.0.0.1:8080/ via HTTP1.server.on (no TLS/ALPN here).
# `/` is index.html, any other path is a file under docs/site/.
#
# Manual only: the port is fixed and the run blocks until Ctrl-C.
#   bend examples/http1/site.bend
#
# Mirror of tests/io/http1/fetch.bend's handler shape (whole-response
# handler reading per request with Static.read_bytes).
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP
import ../../lib/static.bend as Static

def SITE_ROOT() -> String:
  "docs/site/"

def SITE_CAP() -> U32:
  16384

def SITE_PLAIN_PORT() -> U32:
  8080

def site_file.slash(+path: String, has_slash: Bool) -> String:
  match has_slash:
    case True{}:
      String.drop(path, 1n)
    case False{}:
      path

def site_file.root(+path: String, is_root: Bool) -> String:
  match is_root:
    case True{}:
      "index.html"
    case False{}:
      site_file.slash(path, String.starts_with(path, "/"))

def site_file(+path: String) -> String:
  site_file.root(path, String.eq(path, "/"))

def site_headers(+path: String) -> List<&2, HTTP.Hdr>:
  HTTP.Hdr{"content-type", Static.content_type(path)} <> Nil{}

def site_error_headers() -> List<&2, HTTP.Hdr>:
  HTTP.Hdr{"content-type", "text/html"} <> Nil{}

def site_error_body() -> List<&2, U32>:
  HTTP.x_str_bytes("<h1>404 not found</h1>\n")

def site_response(+file: String, r: Result<&1, &1, U32 & String, List<&2, U32>>) -> HTTP.Response:
  match r:
    case Fail{(code, msg)}:
      HTTP.Response{code, site_error_headers(), site_error_body()}
    case Done{+body}:
      HTTP.Response{200, site_headers(file), body}

def site_handler(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, +path, headers, body}:
      do IO<HTTP.Response>:
        +file : String = site_file(path)
        r : Result<&1, &1, U32 & String, List<&2, U32>> <- Static.read_bytes(SITE_ROOT(), file, SITE_CAP())
        IO.pure(HTTP.Response, site_response(file, r))

def server_plain(l: Listener) -> IO(String):
  do IO<String>:
    w : Unit <- IO.print("SITE http://127.0.0.1:" ++ U32.show(SITE_PLAIN_PORT()) ++ "/")
    x : Unit <- HTTP1.server.on(~site_handler, l)
    return "plain lane down"

law listen_deep:
  for port: U32
  IO(Result<&1, &1, (U32 & String), Listener>)

def listen_deep(port):
  TCP.listen_backlog(port, TCP.LISTEN_BACKLOG())

def listen_or_die.go(r: Result<&1, &1, (U32 & String), Listener>, port: U32) -> IO(Listener):
  match r:
    case Fail{e}:
      IO.die(Listener, 1, "port busy: " ++ U32.show(port))
    case Done{l}:
      IO.pure(Listener, l)

def listen_or_die(+port: U32) -> IO(Listener):
  do IO<Listener>:
    r : Result<&1, &1, (U32 & String), Listener> <- listen_deep(port)
    listen_or_die.go(r, port)

def main() -> IO(Unit):
  do IO<Unit>:
    plain : Listener <- listen_or_die(SITE_PLAIN_PORT())
    server_plain(plain)
