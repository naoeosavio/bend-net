# io (early_lanes): an early answer across two client lanes.
#
# The server is HTTP2.server.stream.on answering RespondEarly on the head
# (200 plus a short body) and Continue on data. Both clients POST 70000
# bytes, so the flow sender runs out of the default 65535-byte window
# while the response is already on the wire.
#   scen 1 (weight 1): HTTP2.client.stream.once_insecure — the drain
#     counts exactly the early body with one END_STREAM.
#   scen 2 (weight 2): HTTP2.client.concurrent_insecure — one point for
#     the early response with status 200 and the early body.
# Before the fix the sender dropped the response it read while waiting
# for credit (Fail 502 or hang). Golden 3.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

# Bigger than the RFC 9113 section 6.9.2 default window, so the sender
# must stop and read credit before the body is out.
def BODY_LEN() -> Nat:
  70000n

def EARLY_BODY() -> List<&2, U32>:
  [101, 97, 114, 108, 121]

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# Body bytes: position-independent filler, tail-recursive plus one x_cat
# reverse (the pattern tests/io/wsm_bulk_frame.bend uses).
def body_go(+n: Nat, +acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      body_go(p, 46 <> acc)

def body(+n: Nat) -> List<&2, U32>:
  HTTP.x_cat(body_go(n, Nil{}))

# Server: answer the head early, never read the body.
def h(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  match ev:
    case HTTP.SrvReqHead{slot, head}:
      HTTP.RespondEarly{HTTP.Response{200, Nil{}, EARLY_BODY()}}
    case HTTP.SrvReqData{slot, chunk, fin}:
      HTTP.Continue{}

def status_ok(+h: HTTP.Head) -> Bool:
  match h:
    case HTTP.Head{status, headers}:
      U32.is_eq(status, 200)

def hcl_head(ok: Bool) -> HTTP.StreamOut:
  match ok:
    case True{}:
      HTTP.StreamContinue{}
    case False{}:
      HTTP.StreamCancel{}

# Client handler: a non-200 head cancels the drain, so the counts that
# follow cannot score.
def hcl_stream(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  match ev:
    case HTTP.StreamHead{head}:
      hcl_head(status_ok(head))
    case HTTP.StreamData{chunk, fin}:
      HTTP.StreamContinue{}

# Drain counts: total bytes and END_STREAMs seen.
def counts_ok(counts: U32 & U32) -> U32:
  (total, fins) = counts
  U32.mul(b2u(U32.is_eq(total, HTTP.x_len32(EARLY_BODY()))), b2u(U32.is_eq(fins, 1)))

def client_stream_score(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      counts_ok(counts)

def client_stream(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.once_insecure(~hcl_stream, "127.0.0.1", port, "POST", "/early", Nil{}, body(BODY_LEN()))
    IO.pure(U32, client_stream_score(r))

# Concurrent scorer: one point for the early response, nothing else.
def hcl_conc(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      U32.mul(b2u(U32.is_eq(status, 200)), HTTP.x_eq(body, EARLY_BODY()))

def reqs() -> List<&2, HTTP.Request>:
  [HTTP.Request{"POST", "/early", Nil{}, HTTP.body_flat(body(BODY_LEN()))}]

def client_conc_score(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+total}:
      total

def client_conc(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~hcl_conc, "127.0.0.1", port, reqs())
    IO.pure(U32, client_conc_score(r))

def server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.on(~h, l, "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")
    return "up"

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
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

def run(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +a : U32 <- client_stream(port)
    +c : U32 <- client_conc(port)
    +total : U32 = (a + (c * 2 : U32) : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

def run_bound(b: Listener & U32) -> IO(U32):
  (l, port) = b
  run(l, port)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18562)
    run_bound(b)

#|3
