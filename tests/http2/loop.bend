# io (loop): lacos do cliente (client.loop e client.request puros).
# Cenario 1 (loop_on): uma pista sequencial responde tres vazios e um 8 KB
# via client.loop.on e client.loop.exch no mesmo estado. Vale 4.
# Cenario 2 (client_cres): uma conexao roda request duas vezes, exch uma vez
# e on duas vezes; outra pista roda os lotes concurrent e stream.concurrent. Vale 11.
# Dourado total: 4 + 11 = 15.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_LOOP() -> U32:
  18620

def PORT_MIX() -> U32:
  18810

def PORT_BATCH() -> U32:
  18820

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

def bytes.go(n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      bytes.go(p, b, b <> acc)

def bytes(n: Nat, +b: U32) -> List<&2, U32>:
  bytes.go(n, b, Nil{})

def echo.go(is_8k: Bool) -> IO(HTTP.Response):
  match is_8k:
    case True{}:
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, bytes(8192n, 120)})
    case False{}:
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, Nil{}})

def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      echo.go(String.eq(path, "/8k"))

# The streaming handler: continue every event, so the loop counts the
# answer instead of accumulating it.
def h_cont(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  HTTP.StreamContinue{}

def one(+path: String) -> HTTP.Request:
  HTTP.Request{"GET", path, Nil{}, HTTP.body_flat(Nil{})}

def three() -> List<&2, HTTP.Request>:
  one("/empty") <> (one("/empty") <> (one("/empty") <> Nil{}))

def score_counts(r: Result<&1, &1, U32 & String, U32 & U32>, +want_tot: U32, +want_fin: U32, +weight: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      match counts:
        case (tot, fin):
          weigh(Bool.and(U32.is_eq(tot, want_tot), U32.is_eq(fin, want_fin)),
            weight)

# This def scores the sid the loop carried to the next request.
def score_sid(st: HTTP.CliSt, +want: U32, +weight: U32) -> U32:
  weigh(U32.is_eq(HTTP2.client.loop.st_sid(st), want), weight)

def BODY() -> String:
  "hi"

def body_bytes() -> List<&2, U32>:
  HTTP.x_str_bytes(BODY())

def echo_req() -> HTTP.Request:
  HTTP.Request{"GET", "/echo", Nil{}, HTTP.body_flat(Nil{})}

# The buffered handler: a 200 answer with the two-byte body.
def c_echo(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body_bytes()})

# The stream handler: continue every event, so the loop counts the answer.
def hc(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  HTTP.StreamContinue{}

# The concurrent handler: continue every event of its stream.
def hcs(ev: HTTP.CStreamEv) -> HTTP.CStreamOut:
  match ev:
    case HTTP.CStreamHead{+slot, +head}:
      HTTP.CStreamContinue{slot}
    case HTTP.CStreamData{+slot, +chunk, +fin}:
      HTTP.CStreamContinue{slot}

# One response scores one point when its status is 200.
def score_resp(r: Result<&1, &1, U32 & String, HTTP.Response>, +weight: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP.Response{+status, +headers, +body}:
          weigh(U32.is_eq(status, 200), weight)

# One count pair scores its weight when both numbers match.
def c_score_counts(r: Result<&1, &1, U32 & String, U32 & U32>, +wt: U32, +wf: U32, +weight: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      match counts:
        case (t, f):
          weigh(Bool.and(U32.is_eq(t, wt), U32.is_eq(f, wf)), weight)

# The next sid of the carried state scores its weight when it matches.
def c_score_sid(st: HTTP.CliSt, +want: U32, +weight: U32) -> U32:
  weigh(U32.is_eq(HTTP2.client.loop.st_sid(st), want), weight)

# Closes the socket and answers the score.
def mix_close(out: Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt, +acc: U32) -> IO(U32):
  (sock, r, st) = out
  do IO<U32>:
    +a : U32 = (acc + c_score_counts(r, 4, 2, 2) : U32)
    +b : U32 = (a + c_score_sid(st, 11, 1) : U32)
    x : Unit <- TLS.tls_close(sock)
    IO.pure(U32, b)

# Runs the two ordered streamed exchanges over loop.on.
def mix_on(out: Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt, +acc: U32) -> IO(U32):
  (sock, r, st) = out
  do IO<U32>:
    +a : U32 = (acc + c_score_counts(r, 2, 1, 2) : U32)
    out2 : Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt <-
      HTTP2.client.loop.on(~hc, sock, st, HOST(), PORT_MIX(),
        [echo_req(), echo_req()])
    mix_close(out2, a)

# Runs one streamed exchange over loop.exch.
def mix_exch(out: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +acc: U32) -> IO(U32):
  (sock, r, st) = out
  do IO<U32>:
    +a : U32 = (acc + score_resp(r, 1) : U32)
    out2 : Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt <-
      HTTP2.client.loop.exch(~hc, sock, st, HOST(), PORT_MIX(), echo_req())
    mix_on(out2, a)

# Runs the second buffered exchange over client.request.
def mix_req2(out: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +acc: U32) -> IO(U32):
  (sock, r, st) = out
  do IO<U32>:
    +a : U32 = (acc + score_resp(r, 1) : U32)
    out2 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <-
      HTTP2.client.request(sock, st, HOST(), PORT_MIX(), echo_req())
    mix_exch(out2, a)

# Runs the first buffered exchange over client.request.
def mix_req1(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +acc: U32) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, acc)
    case Done{value}:
      (sock, st) = value
      do IO<U32>:
        out : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <-
          HTTP2.client.request(sock, st, HOST(), PORT_MIX(), echo_req())
        mix_req2(out, acc)

# One point for a 200 answer of the buffered batch handler.
def plain(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      weigh(U32.is_eq(status, 200), 1)

# The handler sum of a buffered batch, scored against the wanted sum.
def batch_sum(r: Result<&1, &1, U32 & String, U32>, +want: U32) -> IO(U32):
  match r:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{+n}:
      IO.pure(U32, weigh(U32.is_eq(n, want), 2))

# The buffered batch: the handler sum over the ledger scores two points.
def batch_buf(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <-
      HTTP2.client.concurrent_insecure(~plain, HOST(), port,
        [echo_req(), echo_req()])
    batch_sum(r, 2)

# The stream batch: the counts of the shared batch path score two points.
def batch_str(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <-
      HTTP2.client.stream.concurrent_insecure(~hcs, HOST(), port,
        [echo_req(), echo_req()])
    IO.pure(U32, c_score_counts(r, 4, 2, 2))

law run.last:
  for out: Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt
  IO(U32)

def run.last(out):
  (s, r, st) = out
  do IO<U32>:
    +a : U32 = score_counts(r, 8192, 1, 2)
    +b : U32 = score_sid(st, 9, 1)
    x : Unit <- TLS.tls_close(s)
    IO.pure(U32, (a + b : U32))

law run.exch:
  for s: Socket
  for st: HTTP.CliSt
  IO(U32)

def run.exch(s, st):
  do IO<U32>:
    out : Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt <-
      HTTP2.client.loop.exch(~h_cont, s, st, HOST(), PORT_LOOP(), one("/8k"))
    run.last(out)

law run.eight:
  for out: Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt
  for +a: U32
  for +b: U32
  IO(U32)

def run.eight(out, a, b):
  (s, r, st) = out
  do IO<U32>:
    +c : U32 = score_counts(r, 0, 3, 1)
    +e : U32 <- run.exch(s, st)
    IO.pure(U32, (a + (b + (c + e)) : U32))

law run_conn:
  for conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>
  IO(U32)

def run_conn(conn):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      do IO<U32>:
        out : Socket & Result<&1, &1, U32 & String, U32 & U32> & HTTP.CliSt <-
          HTTP2.client.loop.on(~h_cont, sock, st, HOST(), PORT_LOOP(), three())
        run.eight(out, 0, 0)

law client:
  IO(U32)

def client():
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <-
      HTTP2.client.conn_insecure(HOST(), PORT_LOOP())
    run_conn(conn)

law server_side:
  for l: Listener
  IO(Unit)

def server_side(l):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~echo, l, CERT(), KEY())
    IO.pure(Unit, Unit{})

law server_mix:
  for l: Listener
  IO(String)

def server_mix(l):
  do IO<String>:
    x : Unit <- HTTP2.server.on(~c_echo, l, CERT(), KEY())
    return "up"

law server_batch:
  for l: Listener
  IO(String)

def server_batch(l):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~c_echo, l, CERT(), KEY())
    return "up"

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
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

law run_loop:
  for b: Listener & U32
  IO(U32)

def run_loop(b):
  (l, +port) = b
  do IO<U32>:
    c : Chan(Unit) <- IO.fork(Unit, server_side(l))
    +total : U32 <- client()
    IO.pure(U32, total)

law mix_all:
  for b: Listener & U32
  for b2: Listener & U32
  IO(U32)

def mix_all(b, b2):
  (l1, port1) = b
  (l2, port2) = b2
  do IO<U32>:
    +p2 : U32 = port2
    c1 : Chan(String) <- IO.fork(String, server_mix(l1))
    c2 : Chan(String) <- IO.fork(String, server_batch(l2))
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <-
      HTTP2.client.conn_insecure(HOST(), port1)
    +s1 : U32 <- mix_req1(conn, 0)
    +s2 : U32 <- batch_buf(p2)
    +s3 : U32 <- batch_str(p2)
    +total : U32 = (s1 + (s2 + s3) : U32)
    IO.pure(U32, total)

law run_all:
  for b1: Listener & U32
  for b2: Listener & U32
  for b3: Listener & U32
  IO(U32)

def run_all(b1, b2, b3):
  do IO<U32>:
    +s1 : U32 <- run_loop(b1)
    +s2 : U32 <- mix_all(b2, b3)
    +total : U32 = (s1 + s2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

law main:
  IO(U32)

def main():
  do IO<U32>:
    b : Listener & U32 <- listen_any(TRIES(), PORT_LOOP())
    b2 : Listener & U32 <- listen_any(TRIES(), PORT_MIX())
    b3 : Listener & U32 <- listen_any(TRIES(), PORT_BATCH())
    run_all(b, b2, b3)

#|15
