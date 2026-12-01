# stress_h1: the H1 conformance fixture of tests/conformance/h1spec.sh.
# Plain TCP on PORT (argv[0] or 18961), one lane for every route:
# HTTP1.server.open.on with a pure handler. Routes:
#   POST /echo .... 200 + the request body (CL and chunked bodies).
#   GET /echo ..... 200 empty.
#   GET /up ....... 101 Switching Protocols (any GET /up upgrades: key
#                   validation lives in WSM, not in this lane).
#   * /refuse ..... 200 empty (a refusal stays in the lane: the next
#                   pipelined request can still upgrade).
#   GET /split .... 101 with a split header value: the 500 guard turns
#                   it into a bare 500, never the split.
#   anything else . 404.
# ~K echoes the lent rest back, then closes: the prober pipelines
# head + rest bytes and reads both deliveries back before EOF.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def PORT() -> U32:
  18961

def u32_go(m: Maybe<&2, U32>, +dflt: U32) -> U32:
  match m:
    case None{}:
      dflt
    case Some{v}:
      v

def port_of(xs: List<String>, +dflt: U32) -> U32:
  match xs:
    case +h <> t:
      u32_go(U32.read(h), dflt)
    case Nil{}:
      dflt

def h_up() -> HTTP.Response:
  HTTP.Response{101, [HTTP.Hdr{"Upgrade", "websocket"}, HTTP.Hdr{"Connection", "Upgrade"}, HTTP.Hdr{"Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="}], Nil{}}

def h_go(echo: Bool, up: Bool, refuse: Bool, split: Bool, force: Bool, +body: List<&2, U32>) -> HTTP.Response:
  match echo:
    case True{}:
      HTTP.Response{200, Nil{}, body}
    case False{}:
      match up:
        case True{}:
          h_up()
        case False{}:
          match refuse:
            case True{}:
              HTTP.Response{200, Nil{}, Nil{}}
            case False{}:
              match split:
                case True{}:
                  HTTP.Response{101, [HTTP.Hdr{"x-echo", "v\r\nx-split: 1"}], Nil{}}
                case False{}:
                  match force:
                    case True{}:
                      HTTP.Response{200, [HTTP.Hdr{"connection", "close"}], Nil{}}
                    case False{}:
                      HTTP.Response{404, Nil{}, Nil{}}

def h(req: HTTP.Request) -> HTTP.Response:
  match req:
    case HTTP.Request{+method, +path, +headers, +body}:
      h_go(String.eq(path, "/echo"), Bool.and(String.eq(method, "GET"), String.eq(path, "/up")), String.eq(path, "/refuse"), String.eq(path, "/split"), String.eq(path, "/force-close"), body)

def k_sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s2, _r) = sent
  Socket.close(s2)

def k_echo(sock: Socket, rest: List<&2, U32>) -> IO(Unit):
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- TCP.send_bytes(sock, rest)
    k_sent(sent)

def serve(l: Listener) -> IO(Unit):
  HTTP1.server.open.on(~h, ~k_echo, l)

def after(r: Result<&1, &1, U32 & String, Listener>) -> IO(Unit):
  match r:
    case Fail{e}:
      IO.die(Unit, 1, "listen failed")
    case Done{l}:
      do IO<Unit>:
        x : Unit <- IO.print("LISTEN stress_h1")
        serve(l)

def main() -> IO(Unit):
  do IO<Unit>:
    xs : List<String> <- IO.args()
    r : Result<&1, &1, U32 & String, Listener> <- TCP.listen_backlog(port_of(xs, PORT()), TCP.LISTEN_BACKLOG())
    after(r)
