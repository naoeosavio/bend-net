# Contract: the H1 endpoints speak H1Req/H1Resp and the H1 events.
# No main: check.sh reports the file as a contract.
import Base
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def req() -> HTTP1.H1Req:
  HTTP1.H1Req{"GET", "/", Nil{}, HTTP.body_flat(Nil{})}

def resp() -> HTTP1.H1Resp:
  HTTP1.H1Resp{200, Nil{}, HTTP.body_flat(Nil{})}

def srv_h(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  resp()

def srv_ev(ev: HTTP1.H1SrvEv) -> HTTP1.H1SrvOut:
  match ev:
    case HTTP1.H1ReqHead{head}:
      HTTP1.H1Continue{Nil{}}
    case HTTP1.H1ReqData{+head, +buf, len, packed, +fin, +rev}:
      HTTP1.H1Continue{rev}

def cli_ev(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliContinue{}

def s_once(l: Listener) -> IO(Unit):
  HTTP1.server.once(~srv_h, l)

def s_on(l: Listener) -> IO(Unit):
  HTTP1.server.on(~srv_h, l)

def s_stream_once(l: Listener) -> IO(Unit):
  HTTP1.server.stream.once(~srv_ev, l, False{})

def s_stream_on(l: Listener) -> IO(Unit):
  HTTP1.server.stream.on(~srv_ev, l, False{})

def c_once() -> IO(Result<&1, &1, U32 & String, HTTP1.H1Resp>):
  HTTP1.client.once("127.0.0.1", 1, req())

def c_on() -> IO(Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>>):
  HTTP1.client.on("127.0.0.1", 1, [req()])

def c_stream_once() -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  HTTP1.client.stream.once(~cli_ev, "127.0.0.1", 1, req(), False{})

def c_stream_on() -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  HTTP1.client.stream.on(~cli_ev, "127.0.0.1", 1, [req()], False{})

def c_open() -> IO(Result<&1, &1, U32 & String, Socket & HTTP1.H1Resp & List<&2, U32>>):
  HTTP1.client.open("127.0.0.1", 1, req())

def c_fetch_bytes() -> IO(Result<&1, &1, U32 & String, HTTP.Bytes>):
  HTTP1.fetch_bytes("http://127.0.0.1:1/")
