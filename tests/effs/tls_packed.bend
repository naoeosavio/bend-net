# TLS packed effects: tls_send_packed / tls_recv_packed round trip over a
# real handshake. The server answers four random bytes packed one per
# cell; the client must read back the same word. Cert from tests/io.
import Base
import ../../lib/tls.bend as TLS
import ../../lib/tcp.bend as TCP

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def PORT() -> U32:
  19994

def WORD() -> U32:
  1633837924


def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def score(r: Result<&1, &1, U32 & String, List<&2, U32>>) -> U32:
  match r:
    case Done{ws}:
      match ws:
        case w <> Nil{}:
          b2u(U32.is_eq(w, WORD()))
        case _:
          0
    case Fail{e}:
      0

def client_done(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(U32):
  (s2, r) = got
  do IO<U32>:
    x : Unit <- TLS.tls_close(s2)
    IO.pure(U32, score(r))

def client_recv(s: Socket) -> IO(U32):
  do IO<U32>:
    got : Socket & Result<&1, &1, (U32 & String), List<&2, U32>> <- TLS.tls_recv_packed(s, 16)
    client_done(got)

def client_sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s2, r) = sent
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- TLS.tls_close(s2)
        IO.pure(U32, 0)
    case Done{u}:
      client_recv(s2)

def client_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_packed(sock, [WORD()])
        client_sent(sent)

def server_sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s3, r) = sent
  do IO<Unit>:
    x : Unit <- TLS.tls_close(s3)
    IO.pure(Unit, Unit{})



def server_echo_got(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(Unit):
  (s2, r) = got
  match r:
    case Fail{e}:
      do IO<Unit>:
        x : Unit <- TLS.tls_close(s2)
        IO.pure(Unit, Unit{})
    case Done{+ws}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_packed(s2, ws)
        server_sent(sent)


def server_echo(sock: Socket) -> IO(Unit):
  do IO<Unit>:
    got : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_packed(sock, 16)
    server_echo_got(got)

def srv_conn(m: Listener & Result<&1, &1, (U32 & String), Socket>) -> IO(Unit):
  (l, ar) = m
  do IO<Unit>:
    a : Socket <- IO.pass(Socket, ar)
    server_echo(a)

def server(l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, (U32 & String), Socket> <- TLS.tls_accept(l, CERT(), KEY())
    srv_conn(m)

def retry(port: U32, r: Result<&1, &1, (U32 & String), Listener>, rest: IO(Listener & U32)) -> IO(Listener & U32):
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
        retry(port, r, rest)

def run(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, server(l))
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure("127.0.0.1", port)
    client_conn(conn)

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, PORT())
    +n : U32 <- run(b)
    w : Unit <- IO.print(U32.show(n))
    IO.pure(U32, n)

#|1
