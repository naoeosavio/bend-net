# bench (client_close): o cliente H1 contra um servidor que pede
# Connection: close em cada resposta, e contra um servidor keep-alive.
# Imprime os contadores e os tempos em milissegundos.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def cert() -> String:
  "tests/io/tls_test_cert.pem"

def key() -> String:
  "tests/io/tls_test_key.pem"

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

def close_handler(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  HTTP1.resp(200, [HTTP.Hdr{"connection", "close"}], HTTP.x_str_bytes("ok"))

def keep_handler(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("ok"))

def mk_reqs.go(n: Nat, acc: List<&2, HTTP1.H1Req>) -> List<&2, HTTP1.H1Req>:
  match n:
    case 0n:
      acc
    case 1n+p:
      mk_reqs.go(p, HTTP1.H1Req{"GET", "/x", Nil{}, HTTP.body_flat(Nil{})} <> acc)

def reqs(n: Nat) -> List<&2, HTTP1.H1Req>:
  mk_reqs.go(n, Nil{})

def h_all(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliContinue{}

def count_ok_go(rs: List<&2, HTTP1.H1Resp>, acc: U32) -> U32:
  match rs:
    case Nil{}:
      acc
    case HTTP1.H1Resp{status, headers, body} <> t:
      +ok = Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(HTTP.body_bytes(body), HTTP.x_str_bytes("ok")), 1))
      count_ok_go(t, (acc + Bool.pick(U32, ok, 1, 0) : U32))

def count_ok(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+rs}:
      count_ok_go(rs, 0)

def count_stream(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32 & U32:
  match r:
    case Fail{e}:
      (0, 0)
    case Done{counts}:
      counts

def print_ok(+label: String, +ok: U32, +n: U32, +ms: U32) -> IO(Unit):
  IO.print(label ++ " ok=" ++ U32.show(ok) ++ " n=" ++ U32.show(n) ++ " ms=" ++ U32.show(ms))

def print_stream(+label: String, got: U32 & U32, +n: U32, +ms: U32) -> IO(Unit):
  (bs, ck) = got
  IO.print(label ++ " bytes=" ++ U32.show(bs) ++ " chunks=" ++ U32.show(ck) ++ " n=" ++ U32.show(n) ++ " ms=" ++ U32.show(ms))

def run_tcp_close(b: Listener & U32) -> IO(Unit):
  (l, +port) = b
  do IO<Unit>:
    c : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on(~close_handler, l))
    t0 : Nat <- IO.now()
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on("127.0.0.1", port, reqs(20n))
    t1 : Nat <- IO.now()
    print_ok("tcp_close", count_ok(r), 20, U32.from_nat(Nat.sub(t1, t0)))

def run_tls_close(b: Listener & U32) -> IO(Unit):
  (l, +port) = b
  do IO<Unit>:
    c : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on_secure(~close_handler, l, cert(), key()))
    t0 : Nat <- IO.now()
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on_insecure("127.0.0.1", port, reqs(20n))
    t1 : Nat <- IO.now()
    print_ok("tls_close", count_ok(r), 20, U32.from_nat(Nat.sub(t1, t0)))

def run_stream_close(b: Listener & U32) -> IO(Unit):
  (l, +port) = b
  do IO<Unit>:
    c : Chan(Unit) <- IO.fork(Unit, HTTP1.server.on_secure(~close_handler, l, cert(), key()))
    t0 : Nat <- IO.now()
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP1.client.stream.on_insecure(~h_all, "127.0.0.1", port, reqs(10n), False{})
    t1 : Nat <- IO.now()
    print_stream("stream_close", count_stream(r), 10, U32.from_nat(Nat.sub(t1, t0)))

def run_tcp_keep(b: Listener & U32) -> IO(Unit):
  (l, +port) = b
  do IO<Unit>:
    c : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once(~keep_handler, l))
    t0 : Nat <- IO.now()
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on("127.0.0.1", port, reqs(2000n))
    t1 : Nat <- IO.now()
    print_ok("tcp_keep", count_ok(r), 2000, U32.from_nat(Nat.sub(t1, t0)))

def run_tls_keep(b: Listener & U32) -> IO(Unit):
  (l, +port) = b
  do IO<Unit>:
    c : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once_secure(~keep_handler, l, cert(), key()))
    t0 : Nat <- IO.now()
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on_insecure("127.0.0.1", port, reqs(2000n))
    t1 : Nat <- IO.now()
    print_ok("tls_keep", count_ok(r), 2000, U32.from_nat(Nat.sub(t1, t0)))

def run_stream_keep(b: Listener & U32) -> IO(Unit):
  (l, +port) = b
  do IO<Unit>:
    c : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once_secure(~keep_handler, l, cert(), key()))
    t0 : Nat <- IO.now()
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP1.client.stream.on_insecure(~h_all, "127.0.0.1", port, reqs(1000n), False{})
    t1 : Nat <- IO.now()
    print_stream("stream_keep", count_stream(r), 1000, U32.from_nat(Nat.sub(t1, t0)))

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(8n, 21400)
    a : Unit <- run_tcp_close(b1)
    b2 : Listener & U32 <- listen_any(8n, 21401)
    b : Unit <- run_tls_close(b2)
    b3 : Listener & U32 <- listen_any(8n, 21402)
    c : Unit <- run_stream_close(b3)
    b4 : Listener & U32 <- listen_any(8n, 21403)
    d : Unit <- run_tcp_keep(b4)
    b5 : Listener & U32 <- listen_any(8n, 21404)
    e : Unit <- run_tls_keep(b5)
    b6 : Listener & U32 <- listen_any(8n, 21405)
    f : Unit <- run_stream_keep(b6)
    z : U32 <- IO.die(U32, 0, "")
    return z
