# io (fetch_lanes): the convenience layer of the H1 module
# (task-083) against one plain peer and one TLS peer.
#
# The lanes dial and close:
#   - fetch("http://...") and fetch_bytes: the cleartext arm, the TCP of
#     client.once.
#   - fetch_insecure("http://..."): the marker is idle on cleartext, the
#     same TCP arm (the house rule: the marker never picks the transport).
#   - fetch_insecure / fetch_bytes_insecure("https://..."): the TLS arm
#     without chain verify.
#   - fetch("https://...") and request / request_bytes: the loopback cert
#     is self-signed, so the verified dial fails 614 before any request
#     byte.
#   - fetch("ftp://..."): 400 bad scheme before any dial.
#   - request_insecure / request_bytes_insecure: POST echo over TLS.
#   - request_insecure("", ...) and request_bytes_insecure(..., 0, ...):
#     400 bad request before any dial.
#
# Score: 13 lanes, golden 13.
import Base
import ../../../lib/tcp.bend as TCP
import ../../../lib/http1.bend as HTTP1
import ../../../lib/http.bend as HTTP

def PORT() -> U32:
  18741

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

# The fetch lanes send GET with an empty body, so the peer answers hello.
# The request lanes send hello, so the peer echoes it.
def answer(+body: List<&2, U32>, is_empty: Bool) -> HTTP.Response:
  match is_empty:
    case True{}:
      HTTP.Response{200, Nil{}, HTTP.x_str_bytes("hello")}
    case False{}:
      HTTP.Response{200, Nil{}, body}

def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body}:
      IO.pure(HTTP.Response, answer(body, List.is_empty(&2, U32, body)))

def plain_url(+path: String, port: U32) -> String:
  "http://127.0.0.1:" ++ U32.show(port) ++ path

def tls_url(+path: String, port: U32) -> String:
  "https://127.0.0.1:" ++ U32.show(port) ++ path

def text_is(r: Result<&1, &1, U32 & String, String>, +want: String) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+body}:
      weigh(String.eq(body, want), 1)

def mul_eq(+acc: U32, same: Bool) -> U32:
  match same:
    case True{}:
      acc
    case False{}:
      0

def bytes_eq(a: List<&2, U32>, b: List<&2, U32>) -> U32:
  match a b:
    case Nil{} Nil{}:
      1
    case h1 <> t1 h2 <> t2:
      mul_eq(bytes_eq(t1, t2), U32.is_eq(h1, h2))
    case _ _:
      0

def bytes_is(r: Result<&1, &1, U32 & String, List<&2, U32>>, +want: List<&2, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+body}:
      weigh(U32.is_eq(bytes_eq(body, want), 1), 1)

def code_is_go(e: U32 & String, +want: U32) -> U32:
  match e:
    case (+c, m):
      weigh(U32.is_eq(c, want), 1)

def text_code(r: Result<&1, &1, U32 & String, String>, +want: U32) -> U32:
  match r:
    case Fail{e}:
      code_is_go(e, want)
    case Done{+body}:
      0

def bytes_code(r: Result<&1, &1, U32 & String, List<&2, U32>>, +want: U32) -> U32:
  match r:
    case Fail{e}:
      code_is_go(e, want)
    case Done{+body}:
      0

def hello() -> String:
  "hello"

def hello_bytes() -> List<&2, U32>:
  [104, 101, 108, 108, 111]

law lane_fetch_plain:
  for port: U32
  IO(U32)

def lane_fetch_plain(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.fetch(plain_url("/hello", port))
    IO.pure(U32, text_is(r, hello()))

law lane_fetch_bytes_plain:
  for port: U32
  IO(U32)

def lane_fetch_bytes_plain(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, U32>> <-
      HTTP1.fetch_bytes(plain_url("/hello", port))
    IO.pure(U32, bytes_is(r, hello_bytes()))

# The idle-marker row: http:// walks the TCP arm whatever the flag is.
law lane_insecure_plain:
  for port: U32
  IO(U32)

def lane_insecure_plain(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.fetch_insecure(plain_url("/hello", port))
    IO.pure(U32, text_is(r, hello()))

law lane_fetch_tls:
  for port: U32
  IO(U32)

def lane_fetch_tls(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.fetch_insecure(tls_url("/hello", port))
    IO.pure(U32, text_is(r, hello()))

law lane_fetch_bytes_tls:
  for port: U32
  IO(U32)

def lane_fetch_bytes_tls(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, U32>> <-
      HTTP1.fetch_bytes_insecure(tls_url("/hello", port))
    IO.pure(U32, bytes_is(r, hello_bytes()))

law lane_verify:
  for port: U32
  IO(U32)

def lane_verify(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.fetch(tls_url("/hello", port))
    IO.pure(U32, text_code(r, 614))

law lane_bad_scheme:
  IO(U32)

def lane_bad_scheme():
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.fetch("ftp://127.0.0.1:1/hello")
    IO.pure(U32, text_code(r, 400))

law lane_request:
  for port: U32
  IO(U32)

def lane_request(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.request_insecure(HOST(), port, "/echo", "POST", Nil{}, hello())
    IO.pure(U32, text_is(r, hello()))

law lane_request_bytes:
  for port: U32
  IO(U32)

def lane_request_bytes(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, U32>> <-
      HTTP1.request_bytes_insecure(HOST(), port, "/echo", "POST", Nil{}, hello_bytes())
    IO.pure(U32, bytes_is(r, hello_bytes()))

law lane_request_verify:
  for port: U32
  IO(U32)

def lane_request_verify(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.request(HOST(), port, "/echo", "POST", Nil{}, hello())
    IO.pure(U32, text_code(r, 614))

# The bare bytes entry: the same verified dial, the raw projection.
law lane_request_bytes_verify:
  for port: U32
  IO(U32)

def lane_request_bytes_verify(port):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, U32>> <-
      HTTP1.request_bytes(HOST(), port, "/echo", "POST", Nil{}, hello_bytes())
    IO.pure(U32, bytes_code(r, 614))

law lane_bad_host:
  IO(U32)

def lane_bad_host():
  do IO<U32>:
    r : Result<&1, &1, U32 & String, String> <-
      HTTP1.request_insecure("", 1, "/echo", "GET", Nil{}, "")
    IO.pure(U32, text_code(r, 400))

law lane_bad_port:
  IO(U32)

def lane_bad_port():
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, U32>> <-
      HTTP1.request_bytes_insecure(HOST(), 0, "/echo", "GET", Nil{}, Nil{})
    IO.pure(U32, bytes_code(r, 400))

# Driver
# ---------------------------------------------------------------------

law lanes:
  for +plain: U32
  for +tls: U32
  IO(U32)

def lanes(plain, tls):
  do IO<U32>:
    +a : U32 <- lane_fetch_plain(plain)
    +b : U32 <- lane_fetch_bytes_plain(plain)
    +c : U32 <- lane_insecure_plain(plain)
    +d : U32 <- lane_fetch_tls(tls)
    +e : U32 <- lane_fetch_bytes_tls(tls)
    +f : U32 <- lane_verify(tls)
    +g : U32 <- lane_bad_scheme()
    +h : U32 <- lane_request(tls)
    +i : U32 <- lane_request_bytes(tls)
    +j : U32 <- lane_request_verify(tls)
    +k : U32 <- lane_bad_host()
    +l : U32 <- lane_bad_port()
    +m : U32 <- lane_request_bytes_verify(tls)
    IO.pure(U32, (a + (b + (c + (d + (e + (f + (g + (h + (i + (j + (k + (l + m))))))))))) : U32))

law server_plain:
  for l: Listener
  IO(Unit)

def server_plain(l):
  do IO<Unit>:
    x : Unit <- HTTP1.server.on(~echo, l)
    IO.pure(Unit, Unit{})

law server_tls:
  for l: Listener
  IO(Unit)

def server_tls(l):
  do IO<Unit>:
    x : Unit <- HTTP1.server.on_secure(~echo, l, CERT(), KEY())
    IO.pure(Unit, Unit{})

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
  for b1: Listener & U32
  for b2: Listener & U32
  IO(U32)

def main_go(b1, b2):
  (l1, +plain) = b1
  (l2, +tls) = b2
  do IO<U32>:
    c1 : Chan(Unit) <- IO.fork(Unit, server_plain(l1))
    c2 : Chan(Unit) <- IO.fork(Unit, server_tls(l2))
    +total : U32 <- lanes(plain, tls)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

law drive:
  IO(U32)

def drive():
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(TRIES(), PORT())
    b2 : Listener & U32 <- listen_any(TRIES(), PORT())
    main_go(b1, b2)

law main:
  IO(U32)

def main():
  do IO<U32>:
    drive()

#|13
