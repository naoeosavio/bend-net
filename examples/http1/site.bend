# The library's own site, plaintext H1 only (manual only).
# Port of the plain lane of examples/httpx/httpx_site.bend:
# http://127.0.0.1:8080/ via HTTP1.server.on (no TLS/ALPN here).
# `/` answers the index marker as text/html, `/style.css` the css
# marker as text/css, anything else 404 — literals, not files.
#
# Manual only: the port is fixed and the run blocks until Ctrl-C.
#   bend examples/http1/site.bend
#
# HTTP1.server.on takes a pure handler (Request -> Response), so unlike
# the httpx_site mode-1 handler it cannot read per request with
# Static.read_bytes (that needs IO). This mirrors the httpx_site mode-2
# shape instead: a pure classifier over literal pages.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP
import ../../lib/static.bend as Static

def SITE_PLAIN_PORT() -> U32:
  8080

def site_headers(+path: String) -> List<&2, HTTP.Hdr>:
  HTTP.Hdr{"content-type", Static.content_type(path)} <> Nil{}

def site_error_headers() -> List<&2, HTTP.Hdr>:
  HTTP.Hdr{"content-type", "text/html"} <> Nil{}

def site_error_body() -> List<&2, U32>:
  HTTP.x_str_bytes("<h1>404 not found</h1>\n")

def site_index_body() -> List<&2, U32>:
  HTTP.x_str_bytes("<h1>bend-net</h1><p>plain H1 mode</p>\n")

def site_css_body() -> List<&2, U32>:
  HTTP.x_str_bytes("body { font-family: monospace; }\n")

def site_ans.css(+path: String, is_css: Bool) -> HTTP1.H1Resp:
  match is_css:
    case True{}:
      HTTP1.resp(200, site_headers("style.css"), site_css_body())
    case False{}:
      HTTP1.resp(404, site_error_headers(), site_error_body())

def site_ans.root(+path: String, is_root: Bool) -> HTTP1.H1Resp:
  match is_root:
    case True{}:
      HTTP1.resp(200, site_headers("index.html"), site_index_body())
    case False{}:
      site_ans.css(path, String.eq(path, "/style.css"))

def site_ans(+path: String) -> HTTP1.H1Resp:
  site_ans.root(path, String.eq(path, "/"))

def site_handler(req: HTTP.Request) -> HTTP1.H1Resp:
  match req:
    case HTTP.Request{method, +path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      site_ans(path)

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
    s : String <- server_plain(plain)
    return Unit{}
