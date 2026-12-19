# io (client_multi): two multi-request clients against one
# mini-H2 server (server.concurrent echoing the body).
#   scen 1 (weight 1): HTTP2.client.concurrent_insecure with 4 POSTs
#     (sids 1,3,5,7) back-to-back — one point per echo body.
#   scen 2 (weight 2): one conn_insecure dial, then 3 client.request
#     POSTs ("hello-0/1/2") on sids 1,3,5 threading the CliSt.
# Golden 10.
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

# --- scen 1: the concurrent batch ---

def is_want(+body: List<&2, U32>) -> Bool:
  Bool.or(Bool.or(U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-0")), 1), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-1")), 1)), Bool.or(U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-2")), 1), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes("hello-3")), 1)))

def h(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      b2u(Bool.and(U32.is_eq(status, 200), is_want(body)))

def reqs() -> List<&2, HTTP.Request>:
  [HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-0"))}, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-1"))}, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-2"))}, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-3"))}]

def client_conc_score(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+total}:
      total

def client_conc(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~h, "127.0.0.1", port, reqs())
    IO.pure(U32, client_conc_score(r))

# --- scen 2: the keep-alive sequence ---

def score_one(+want: String, r: Result<&1, &1, U32 & String, HTTP.Response>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP.Response{+status, +headers, +body}:
          b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(body, HTTP.x_str_bytes(want)), 1)))

def close_sum(sock: Socket, +a: U32, +b: U32, +c: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(sock)
    IO.pure(U32, (a + b + c : U32))

def req3(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +s12: U32) -> IO(U32):
  (sock3, r3, st3) = got
  do IO<U32>:
    +c : U32 = score_one("hello-2", r3)
    close_sum(sock3, s12, c, 0)

def req2(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +s1: U32, +port: U32) -> IO(U32):
  (sock2, r2, st2) = got
  do IO<U32>:
    +s12 : U32 = (s1 + score_one("hello-1", r2) : U32)
    got3 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <-
      HTTP2.client.request(sock2, st2, "127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-2"))})
    req3(got3, s12)

def req1(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +port: U32) -> IO(U32):
  (sock1, r1, st1) = got
  do IO<U32>:
    +s1 : U32 = score_one("hello-0", r1)
    got2 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <-
      HTTP2.client.request(sock1, st1, "127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-1"))})
    req2(got2, s1, port)

def go_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +port: U32) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock0, st0) = value
      do IO<U32>:
        got1 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <-
          HTTP2.client.request(sock0, st0, "127.0.0.1", port, HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello-0"))})
        req1(got1, port)

def client_keep(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure("127.0.0.1", port)
    go_conn(conn, port)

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
    +a : U32 <- client_conc(port)
    +k : U32 <- client_keep(port)
    +total : U32 = (a + (k * 2 : U32) : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

law main:
  IO(U32)

def main():
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18440)
    main_go(b)

#|10
