# io (client_close): the one-shot client lanes announce close.
# client.once and client.stream.once always close the socket after the
# answer, so RFC 9112 9.3 wants "Connection: close" on the wire. The
# raw server answers 200 with body "1" when it saw the option and "0"
# when not; the clients score on what came back.
#   1. once ......... client.once GET /echo: status 200, body "1".
#   2. stream_once .. client.stream.once GET /echo: 1 byte in 1 chunk.
# Golden 2.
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

def mark_go(has: Bool) -> String:
  match has:
    case True{}:
      "1"
    case False{}:
      "0"

def mark(+raw: String) -> String:
  mark_go(String.contains(raw, "connection: close"))

def resp_text(+m: String) -> String:
  "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n" ++ m

@unsafe
def srv_head(phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, found: Bool, fuel: Nat) -> IO(Socket & String):
  match phase:
    case 0:
      (s, r) = got
      match r:
        case Fail{e}:
          IO.pure(Socket & String, (s, ""))
        case Done{+part}:
          +acc2 : List<&2, U32> = List.append(&2, U32, acc, part)
          srv_head(1, (s, Done{Nil{}}), acc2, String.contains(HTTP.x_bytes_str(acc2), "\r\n\r\n"), fuel)
    case 1:
      (s1, _r1) = got
      match found:
        case True{}:
          IO.pure(Socket & String, (s1, HTTP.x_bytes_str(acc)))
        case False{}:
          match fuel:
            case 0n:
              IO.pure(Socket & String, (s1, ""))
            case 1n+f:
              do IO<Socket & String>:
                got2 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TCP.recv_bytes(s1, 4096)
                srv_head(0, got2, acc, False{}, f)
    case _:
      (s9, _r9) = got
      IO.pure(Socket & String, (s9, ""))

def srv_done(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = sent
  match r:
    case Fail{e}:
      Socket.close(s)
    case Done{u}:
      Socket.close(s)

def srv_answer(pair: Socket & String) -> IO(Unit):
  (sock, raw) = pair
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- TCP.send_bytes(sock, HTTP.x_str_bytes(resp_text(mark(raw))))
    srv_done(sent)

def srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(Unit):
  (l, r) = m
  match r:
    case Fail{e}:
      Listener.close(l)
    case Done{sock}:
      do IO<Unit>:
        pair : Socket & String <- srv_head(0, (sock, Done{Nil{}}), Nil{}, False{}, 8n)
        srv_answer(pair)

def srv_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TCP.accept(l)
    srv_conn(m)

# The stream handler that never stops the read.
def h_all(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliContinue{}

def score_resp(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP1.H1Resp{+status, +headers, +body}:
          b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(HTTP.body_bytes(body), HTTP.x_str_bytes("1")), 1)))

def score_counts(r: Result<&1, &1, U32 & String, U32 & U32>, +want_t: U32, +want_c: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      match counts:
        case (t, c):
          b2u(Bool.and(U32.is_eq(t, want_t), U32.is_eq(c, want_c)))

def cli_once(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- HTTP1.client.once("127.0.0.1", port, HTTP1.H1Req{"GET", "/echo", Nil{}, HTTP.body_flat(Nil{})})
    IO.pure(U32, score_resp(r))

def cli_stream(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & U32> <- HTTP1.client.stream.once(~h_all, "127.0.0.1", port, HTTP1.H1Req{"GET", "/echo", Nil{}, HTTP.body_flat(Nil{})}, False{})
    IO.pure(U32, score_counts(r, 1, 1))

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

def run_once(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    c : Chan(Unit) <- IO.fork(Unit, srv_side(l))
    cli_once(port)

def run_stream(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    c : Chan(Unit) <- IO.fork(Unit, srv_side(l))
    cli_stream(port)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, 18720)
    a : U32 <- run_once(b1)
    b2 : Listener & U32 <- listen_any(32n, 18721)
    c : U32 <- run_stream(b2)
    +total : U32 = (a + c : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|2
