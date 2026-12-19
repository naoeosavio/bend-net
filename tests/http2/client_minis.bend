# io (client_minis): the three small client entries against one
# mini-H2 server (server.concurrent echoing the body).
#   scen 1 (weight 1): HTTP2.client.once_insecure POST "hello" — status
#     200 and body echo.
#   scen 2 (weight 2): HTTP2.client.on_insecure with 3 requests
#     ("hello-0/1/2") on one dial (sids 1,3,5) — one point per echo.
#   scen 4 (weight 4): HTTP2.client.stream.once_insecure POST "hello"
#     with a pure Continue handler — total bytes 5 and fins 1.
# Golden 11. Covers the bend-to-bend paths with the standalone codec.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def httpx_echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# --- scen 1: the once lane ---

def client_score_body(+status: U32, +body: List<&2, U32>) -> U32:
  b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello")), 1)))

def client_score_resp(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      client_score_body(status, body)

def client_once_score(r: Result<&1, &1, U32 & String, HTTP.Response>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      client_score_resp(resp)

def client_once(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, HTTP.Response> <- HTTP2.client.once_insecure("127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})
    IO.pure(U32, client_once_score(r))

# --- scen 2: the sequential batch lane ---

def is_want(+body: List<&2, U32>) -> Bool:
  Bool.or(Bool.or(U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-0")), 1), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-1")), 1)), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-2")), 1))

def hit(+resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      b2u(Bool.and(U32.is_eq(status, 200), is_want(body)))

def total(rs: List<&2, HTTP.Response>) -> U32:
  match rs:
    case Nil{}:
      0
    case +h <> t:
      (hit(h) + total(t) : U32)

def reqs() -> List<&2, HTTP.Request>:
  [HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-0"))}, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-1"))}, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-2"))}]

def client_seq_score(r: Result<&1, &1, U32 & String, List<&2, HTTP.Response>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+rs}:
      total(rs)

def client_seq(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP.Response>> <- HTTP2.client.on_insecure("127.0.0.1", port, reqs())
    IO.pure(U32, client_seq_score(r))

# --- scen 3: the streaming lane ---

def h(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  match ev:
    case HTTP.StreamHead{head}:
      HTTP.StreamContinue{}
    case HTTP.StreamData{chunk, fin}:
      HTTP.StreamContinue{}

def client_score_counts(counts: U32 & U32) -> U32:
  (total, fins) = counts
  b2u(Bool.and(U32.is_eq(total, 5), U32.is_eq(fins, 1)))

def client_stream_score(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      client_score_counts(counts)

def client_stream(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.once_insecure(~h, "127.0.0.1", port, "POST", "/echo", Nil{}, HTTP.x_str_bytes("hello"))
    IO.pure(U32, client_stream_score(r))

law server_side:
  for l: Listener
  IO(String)

def server_side(l):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~httpx_echo, l, "tests/io/tls_test_cert.pem", "tests/io/tls_test_key.pem")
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

law main_go:
  for b: Listener & U32
  IO(U32)

def main_go(b):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +a : U32 <- client_once(port)
    +q : U32 <- client_seq(port)
    +s : U32 <- client_stream(port)
    +total : U32 = (a + (q * 2 + s * 4 : U32) : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

law main:
  IO(U32)

def main():
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18440)
    main_go(b)

#|11
