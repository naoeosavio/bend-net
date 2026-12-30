# http1 (client_close_contract): contratos que o cliente H1 mantém em todas
# as alternativas do experimento do Connection: close.
#
# Estes casos passam na base e em todas as alternativas. O servidor de uma
# conexão só falha se o cliente abrir outra conexão sem motivo. Cinco casos,
# um ponto cada:
#   1. buffered_keep_tcp ... client.on em lote de 3 numa conexão só.
#   2. buffered_keep_tls ... client.on_insecure em lote de 3 numa conexão só.
#   3. buffered_close_last . close só na última resposta do lote.
#   4. stream_keep_tcp ...... client.stream.on em lote de 3 numa conexão só.
#   5. fetch_one_close ...... fetch_insecure de um pedido recebe "ok".
# Golden 5.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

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

def resp_for_path(is_close: Bool) -> HTTP1.H1Resp:
  match is_close:
    case True{}:
      HTTP1.resp(200, [HTTP.Hdr{"connection", "close"}], HTTP.x_str_bytes("ok"))
    case False{}:
      HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("ok"))

def close_path_handler(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      resp_for_path(String.eq(path, "/close"))

def side_close_once(l: Listener) -> IO(Unit):
  HTTP1.server.once(~close_handler, l)

def side_close_path(l: Listener) -> IO(Unit):
  HTTP1.server.on(~close_path_handler, l)

def side_keep_once(l: Listener) -> IO(Unit):
  HTTP1.server.once(~keep_handler, l)

def side_keep_once_tls(l: Listener) -> IO(Unit):
  HTTP1.server.once_secure(~keep_handler, l, "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")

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

def resp_ok(resp: HTTP1.H1Resp) -> Bool:
  match resp:
    case HTTP1.H1Resp{+status, +headers, +body}:
      Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(HTTP.body_bytes(body), HTTP.x_str_bytes("ok")), 1))

def count_ok_go(rs: List<&2, HTTP1.H1Resp>, acc: U32) -> U32:
  match rs:
    case Nil{}:
      acc
    case r <> t:
      count_ok_go(t, (acc + Bool.pick(U32, resp_ok(r), 1, 0) : U32))

def score_batch(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>>, +want: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+rs}:
      b2u(U32.is_eq(count_ok_go(rs, 0), want))

def score_stream(r: Result<&1, &1, U32 & String, U32 & U32>, +want_b: U32, +want_c: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      match counts:
        case (t, c):
          b2u(Bool.and(U32.is_eq(t, want_b), U32.is_eq(c, want_c)))

def cli_batch3(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on("127.0.0.1", port, reqs(3n))
    IO.pure(U32, score_batch(r, 3))

def cli_batch3_tls(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on_insecure("127.0.0.1", port, reqs(3n))
    IO.pure(U32, score_batch(r, 3))

def cli_stream3(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP1.client.stream.on(~h_all, "127.0.0.1", port, reqs(3n), False{})
    IO.pure(U32, score_stream(r, 6, 3))

def cli_close_last(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1Resp>> <- HTTP1.client.on("127.0.0.1", port,
      [HTTP1.H1Req{"GET", "/a", Nil{}, HTTP.body_flat(Nil{})},
       HTTP1.H1Req{"GET", "/close", Nil{}, HTTP.body_flat(Nil{})}])
    IO.pure(U32, score_batch(r, 2))

def fetch_score(r: Result<&1, &1, U32 & String, String>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+body}:
      b2u(String.eq(body, "ok"))

def cli_fetch(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <- HTTP1.fetch_insecure("http://127.0.0.1:" ++ U32.show(port) ++ "/x")
    IO.pure(U32, fetch_score(r))

def run_client(~side: Listener -> IO(Unit), ~cli: U32 -> IO(U32), b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, side(l))
    cli(port)

def case_client(~side: Listener -> IO(Unit), ~cli: U32 -> IO(U32), +port: U32) -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(8n, port)
    run_client(~side, ~cli, b)

def main() -> IO(U32):
  do IO<U32>:
    a : U32 <- case_client(~side_keep_once, ~cli_batch3, 21380)
    b : U32 <- case_client(~side_keep_once_tls, ~cli_batch3_tls, 21381)
    c : U32 <- case_client(~side_close_path, ~cli_close_last, 21382)
    d : U32 <- case_client(~side_keep_once, ~cli_stream3, 21383)
    e : U32 <- case_client(~side_close_once, ~cli_fetch, 21384)
    +total : U32 = (a + b + c + d + e : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|5
