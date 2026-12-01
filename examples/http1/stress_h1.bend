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

# Rota conhecida da RFC 9112 3.2: origem, absoluto já vira origem na lane.
# Asterisco só vale para OPTIONS, autoridade só vale para CONNECT.

def is_known.a(+m: String) -> Bool:
  Bool.or(String.eq(m, "GET"),
    Bool.or(String.eq(m, "HEAD"),
      Bool.or(String.eq(m, "POST"),
        Bool.or(String.eq(m, "PUT"), String.eq(m, "DELETE")))))

def is_known.b(+m: String) -> Bool:
  Bool.or(String.eq(m, "CONNECT"),
    Bool.or(String.eq(m, "OPTIONS"),
      Bool.or(String.eq(m, "TRACE"), String.eq(m, "PATCH"))))

def is_known(+m: String) -> Bool:
  Bool.or(is_known.a(m), is_known.b(m))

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

def h_method.is_head(+body: List<&2, U32>, is_head: Bool) -> HTTP.Response:
  match is_head:
    case True{}:
      HTTP.Response{200, Nil{}, Nil{}}
    case False{}:
      h_go(True{}, False{}, False{}, False{}, False{}, body)

def h_method(+method: String, +path: String, +body: List<&2, U32>) -> HTTP.Response:
  h_method.is_head(body, String.eq(method, "HEAD"))

def h_star(is_options: Bool) -> HTTP.Response:
  match is_options:
    case True{}:
      HTTP.Response{200, Nil{}, Nil{}}
    case False{}:
      HTTP.Response{400, Nil{}, Nil{}}

def h_known.after_echo(+method: String, +path: String, +body: List<&2, U32>, is_echo: Bool) -> HTTP.Response:
  match is_echo:
    case True{}:
      h_method(method, path, body)
    case False{}:
      h_go(False{}, Bool.and(String.eq(method, "GET"), String.eq(path, "/up")), String.eq(path, "/refuse"), String.eq(path, "/split"), String.eq(path, "/force-close"), body)

def h_known.after_connect(+method: String, +path: String, +body: List<&2, U32>, is_connect: Bool) -> HTTP.Response:
  match is_connect:
    case True{}:
      HTTP.Response{200, Nil{}, Nil{}}
    case False{}:
      h_known.after_echo(method, path, body, String.eq(path, "/echo"))

def h_known.after_star(+method: String, +path: String, +body: List<&2, U32>, is_star: Bool) -> HTTP.Response:
  match is_star:
    case True{}:
      h_star(String.eq(method, "OPTIONS"))
    case False{}:
      h_known.after_connect(method, path, body, String.eq(method, "CONNECT"))

def h_known(+method: String, +path: String, +body: List<&2, U32>) -> HTTP.Response:
  h_known.after_star(method, path, body, String.eq(path, "*"))

def h_after_known(+method: String, +path: String, +body: List<&2, U32>, known: Bool) -> HTTP.Response:
  match known:
    case True{}:
      h_known(method, path, body)
    case False{}:
      HTTP.Response{501, Nil{}, Nil{}}

def h(req: HTTP.Request) -> HTTP.Response:
  match req:
    case HTTP.Request{+method, +path, +headers, +body}:
      h_after_known(method, path, body, is_known(method))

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
