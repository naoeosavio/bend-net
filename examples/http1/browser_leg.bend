# The browser leg's H1 server (plain TCP), in the http1 family:
#
#   http://127.0.0.1:19881/echo   POST, byte echo
#   http://127.0.0.1:19881/chunk  GET, the body "Wikipedia"
#   http://127.0.0.1:19881/close  GET, Connection: close
#
# Port of the H1 side of examples/httpx/browser_leg.bend: HTTP1.server.on
# replaces HTTPX.server.on_h1_plain. The WS side is unchanged (WSM).
# Pair with the same tests/rfc/browser.html page; open it from file://
# and press the button for the H1 leg.
#
# Manual only (fixed port, blocks until Ctrl-C):
#   bend examples/http1/browser_leg.bend
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP
import ../../lib/wsm.bend as WSM

def cors() -> List<&2, HTTP.Hdr>:
  [HTTP.Hdr{"Access-Control-Allow-Origin", "*"}]

def close_hdrs() -> List<&2, HTTP.Hdr>:
  [HTTP.Hdr{"Access-Control-Allow-Origin", "*"}, HTTP.Hdr{"Connection", "close"}]

def txt(s: String) -> List<&2, U32>:
  HTTP.x_str_bytes(s)

def is_echo(path: String) -> Bool:
  String.eq(path, "/echo")

def is_chunk(path: String) -> Bool:
  String.eq(path, "/chunk")

def is_close(path: String) -> Bool:
  String.eq(path, "/close")

def route_go(is_echo: Bool, is_chunk: Bool, is_close: Bool, +body: List<&2, U32>) -> HTTP.Response:
  match is_echo is_chunk is_close:
    case True{} _ _:
      HTTP.Response{200, cors(), body}
    case _ True{} _:
      HTTP.Response{200, cors(), txt("Wikipedia")}
    case _ _ True{}:
      HTTP.Response{200, close_hdrs(), txt("bye")}
    case _ _ _:
      HTTP.Response{404, cors(), Nil{}}

def h1_h(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, +path, headers, body}:
      IO.pure(HTTP.Response, route_go(is_echo(path), is_chunk(path), is_close(path), body))

def ws_h(ev: WSM.WSEv) -> IO(WSM.WSOut):
  match ev:
    case WSM.EvMsg{msg}:
      IO.pure(WSM.WSOut, WSM.OutMsg{msg})
    case WSM.EvPing{pay}:
      IO.pure(WSM.WSOut, WSM.OutOp{10, pay})
    case _:
      IO.pure(WSM.WSOut, WSM.OutRaw{Nil{}})

def listen_ok(r: Result<&1, &1, U32 & String, Listener>) -> IO(Listener):
  match r:
    case Fail{e}:
      IO.die(Listener, 1, "listen failed")
    case Done{l}:
      IO.pure(Listener, l)

def h1_side(l: Listener) -> IO(Unit):
  HTTP1.server.on(~h1_h, l)

def main() -> IO(U32):
  do IO<U32>:
    r1 : Result<&1, &1, U32 & String, Listener> <- TCP.listen(19881)
    l1 : Listener <- listen_ok(r1)
    r2 : Result<&1, &1, U32 & String, Listener> <- TCP.listen(19884)
    l2 : Listener <- listen_ok(r2)
    c : Chan(Unit) <- IO.fork(Unit, h1_side(l1))
    z : Unit <- WSM.server_on_sub_plain(~ws_h, ["chat"], l2)
    return 0
