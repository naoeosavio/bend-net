# io (stream_lanes): the event lanes of the H2 module.
#
# One h2 peer answers all of them, and each lane dials, runs its loop
# and closes:
#   - client.stream.once: one POST with a two-byte body, so the answer is
#     a head plus one DATA frame. Counts must be (2, 1).
#   - client.stream.on: two GET in order on one connection. Counts must be
#     (0, 2), one end for each answer.
#   - client.stream.concurrent: the same two GET in flight. Counts must be
#     (0, 2).
# A second peer serves the deep concurrent scenarios (cancel, big body
# past the window, empty batch, slot mismatch):
#   - Cancel at the response head of slot 1 resets only that stream;
#     the batch ends with the bytes and fins of the siblings: 70002, 2.
#   - An empty request list answers Done{(0, 0)} with no dial.
#   - An answer that names another slot fails 502 and never resets a
#     sibling.
# Score: 1 + 2 + 4 for the lanes, 1 + 1 + 1 for the deep dive.
# Golden 10.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_LANES() -> U32:
  18630

def PORT_DEEP() -> U32:
  18581

def TRIES() -> Nat:
  32n

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def HOST() -> String:
  "127.0.0.1"

# This def answers the weight when the check passed, and zero otherwise.
def weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

# The event handlers: continue every event, so the lanes only count.
def h_cont(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  HTTP.StreamContinue{}

def h_ccont(ev: HTTP.CStreamEv) -> HTTP.CStreamOut:
  match ev:
    case HTTP.CStreamHead{+slot, +head}:
      HTTP.CStreamContinue{slot}
    case HTTP.CStreamData{+slot, +chunk, +fin}:
      HTTP.CStreamContinue{slot}

def one() -> HTTP.Request:
  HTTP.Request{"GET", "/echo", Nil{}, HTTP.body_flat(Nil{})}

def two() -> List<&2, HTTP.Request>:
  one() <> (one() <> Nil{})

def score_counts(r: Result<&1, &1, U32 & String, U32 & U32>, +want_tot: U32, +want_fin: U32, +weight: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      match counts:
        case (tot, fin):
          weigh(Bool.and(U32.is_eq(tot, want_tot), U32.is_eq(fin, want_fin)),
            weight)

def lane_once() -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <-
      HTTP2.client.stream.once_insecure(~h_cont, HOST(), PORT_LANES(), "POST",
        "/echo", Nil{}, HTTP.x_str_bytes("ab"))
    IO.pure(U32, score_counts(r, 2, 1, 1))

def lane_on() -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <-
      HTTP2.client.stream.on_insecure(~h_cont, HOST(), PORT_LANES(), two())
    IO.pure(U32, score_counts(r, 0, 2, 2))

def lane_conc() -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <-
      HTTP2.client.stream.concurrent_insecure(~h_ccont, HOST(), PORT_LANES(), two())
    IO.pure(U32, score_counts(r, 0, 2, 4))

def lanes_drive() -> IO(U32):
  do IO<U32>:
    +a : U32 <- lane_once()
    +b : U32 <- lane_on()
    +c : U32 <- lane_conc()
    IO.pure(U32, (a + (b + c) : U32))

# Above the 65535-byte default window, so the server must wait for credit.
def BIG_LEN() -> U32:
  70000

def TWO() -> List<&2, U32>:
  [99, 99]

# The two bytes of the response that the batch skips.
def BIG_TOTAL() -> U32:
  70002

def FINS() -> U32:
  2

# Filler bytes, tail-recursive plus one reverse.
def fill_go(+n: Nat, +acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      fill_go(p, 46 <> acc)

def big() -> List<&2, U32>:
  HTTP.x_cat(fill_go(U32.to_nat(BIG_LEN()), Nil{}))

# Server: answer at the head, by path.
def srv_head(path: String) -> HTTP.SrvOut:
  match path:
    case "/big":
      HTTP.RespondEarly{HTTP.Response{200, Nil{}, big()}}
    case _:
      HTTP.RespondEarly{HTTP.Response{200, Nil{}, TWO()}}

def h_srv(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  match ev:
    case HTTP.SrvReqHead{slot, head}:
      match head:
        case HTTP.ReqHead{+method, +path, +headers}:
          srv_head(path)
    case HTTP.SrvReqData{slot, +chunk, fin}:
      HTTP.Continue{}

# Client: cancel the first stream at its response head, continue the
# others. The slot is the only key a pure client handler has.
def h_cli_head(slot: U32) -> HTTP.CStreamOut:
  match slot:
    case 1:
      HTTP.CStreamCancel{1}
    case _:
      HTTP.CStreamContinue{slot}

def h_cli(ev: HTTP.CStreamEv) -> HTTP.CStreamOut:
  match ev:
    case HTTP.CStreamHead{slot, head}:
      h_cli_head(slot)
    case HTTP.CStreamData{slot, +chunk, fin}:
      HTTP.CStreamContinue{slot}

# A handler bug: the answer names a slot that is not the event's slot.
def h_wrong(ev: HTTP.CStreamEv) -> HTTP.CStreamOut:
  match ev:
    case HTTP.CStreamHead{slot, head}:
      HTTP.CStreamContinue{99}
    case HTTP.CStreamData{slot, +chunk, fin}:
      HTTP.CStreamContinue{99}

def d_reqs() -> List<&2, HTTP.Request>:
  [HTTP.Request{"GET", "/cancel", Nil{}, HTTP.body_flat(Nil{})},
    HTTP.Request{"GET", "/big", Nil{}, HTTP.body_flat(Nil{})},
    HTTP.Request{"GET", "/echo", Nil{}, HTTP.body_flat(Nil{})}]

def d_reqs_one() -> List<&2, HTTP.Request>:
  [HTTP.Request{"GET", "/echo", Nil{}, HTTP.body_flat(Nil{})}]

def deep_counts_ok(counts: U32 & U32) -> U32:
  (total, fins) = counts
  b2u(Bool.and(U32.is_eq(total, BIG_TOTAL()), U32.is_eq(fins, FINS())))

def deep_counts_score(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      deep_counts_ok(counts)

def deep_empty_ok(counts: U32 & U32) -> U32:
  (total, fins) = counts
  b2u(Bool.and(U32.is_eq(total, 0), U32.is_eq(fins, 0)))

def deep_empty_score(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      deep_empty_ok(counts)

def deep_mismatch_score(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{(code, msg)}:
      b2u(Bool.and(U32.is_eq(code, 502), String.eq(msg, "slot mismatch")))
    case Done{counts}:
      0

def deep_batch(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.concurrent_insecure(~h_cli, HOST(), port, d_reqs())
    IO.pure(U32, deep_counts_score(r))

def deep_empty(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.concurrent_insecure(~h_cli, HOST(), port, Nil{})
    IO.pure(U32, deep_empty_score(r))

def deep_mismatch(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.concurrent_insecure(~h_wrong, HOST(), port, d_reqs_one())
    IO.pure(U32, deep_mismatch_score(r))

def deep_clients(+port: U32) -> IO(U32):
  do IO<U32>:
    +s1 : U32 <- deep_batch(port)
    +s2 : U32 <- deep_empty(port)
    +s3 : U32 <- deep_mismatch(port)
    IO.pure(U32, (s1 + s2 + s3 : U32))

def server_side_lib(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~echo, l, CERT(), KEY())
    IO.pure(Unit, Unit{})

def server_side_deep(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.concurrent(~h_srv, l, CERT(), KEY())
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

def run_lanes(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    c : Chan(Unit) <- IO.fork(Unit, server_side_lib(l))
    +total : U32 <- lanes_drive()
    IO.pure(U32, total)

def run_deep(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_deep(l))
    +total : U32 <- deep_clients(port)
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(TRIES(), PORT_LANES())
    b2 : Listener & U32 <- listen_any(TRIES(), PORT_DEEP())
    +t1 : U32 <- run_lanes(b1)
    +t2 : U32 <- run_deep(b2)
    +total : U32 = (t1 + t2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|10
