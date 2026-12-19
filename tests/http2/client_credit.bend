# io (client_credit): the client credits the receive window back.
#
# Library server (concurrent, 20000-byte bodies), lib clients:
#   scen 1 (5 points): HTTP2.client.on with five requests on one
#     connection — one point per 200 and full body. Every frame stays
#     in the batch until the last one: the END_STREAM frame answers the
#     connection remainder alone, or the peer runs out after three.
#   scen 2 (2 points): HTTP2.client.concurrent_insecure with four
#     requests in flight — the handler sum plus one for finishing.
# Canned server, concurrent client:
#   scen 3 (1 point): the peer answers HEADERS plus three DATA frames
#     of 16384 bytes (49152) and waits for a connection WINDOW_UPDATE
#     before the last 100 bytes — status 200 and the full body prove
#     every DATA frame is credited.
# Golden 8.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_LIB() -> U32:
  18793

def PORT_CANNED() -> U32:
  18569

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

# The body of each answer: below x_wu_half(), so only the last frame of
# it can flush, and above the frame size, so it takes two frames.
def BODY() -> U32:
  20000

# The requests of the run, all on one connection.
def REQUESTS() -> U32:
  5

# The requests in flight, whose bodies together pass the window.
def CONC() -> U32:
  4

# Three chunks inside the default window plus a tail that needs credit.
def CHUNK() -> U32:
  16384

def CHUNKS() -> U32:
  3

def TAIL() -> U32:
  100

def WANT_LEN() -> U32:
  (CHUNK() * CHUNKS() + TAIL() : U32)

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

def fill_go(+n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      fill_go(p, b, b <> acc)

def fill(+n: U32, +b: U32) -> List<&2, U32>:
  fill_go(U32.to_nat(n), b, Nil{})

# Filler bytes, tail-recursive plus one reverse (the mold the other task
# 042 tests use).
def cfill_go(+n: Nat, +acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      cfill_go(p, 46 <> acc)

def cfill(+n: U32) -> List<&2, U32>:
  HTTP.x_cat(cfill_go(U32.to_nat(n), Nil{}))

def head_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":status", "200"}])

# A good answer: status 200 and the whole body.
def body_ok(resp: HTTP.Response) -> Bool:
  match resp:
    case HTTP.Response{status, headers, body}:
      Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_len32(body), BODY()))

def oks(+rs: List<&2, HTTP.Response>, acc: U32) -> U32:
  match rs:
    case Nil{}:
      acc
    case +h <> t:
      oks(t, (acc + weigh(body_ok(h), 1) : U32))

def score_of(r: Result<&1, &1, U32 & String, List<&2, HTTP.Response>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{rs}:
      oks(rs, 0)

# The concurrent lane answers the handler sum: every finished body is
# BODY() bytes, so four of them add up to CONC() * BODY().
def sum_h(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{status, headers, body}:
      HTTP.x_len32(body)

def conc_score(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+sum}:
      U32.add(1, weigh(U32.is_eq(sum, U32.mul(BODY(), CONC())), 1))

# Builds the request list, one GET for each slot.
def oreqs_go(+n: Nat, acc: List<&2, HTTP.Request>) -> List<&2, HTTP.Request>:
  match n:
    case 0n:
      acc
    case 1n+p:
      oreqs_go(p, (HTTP.Request{"GET", "/credit", Nil{}, HTTP.body_flat(Nil{})} <> acc))

def oreqs() -> List<&2, HTTP.Request>:
  oreqs_go(U32.to_nat(REQUESTS()), Nil{})

def oreqs_n(+n: U32) -> List<&2, HTTP.Request>:
  oreqs_go(U32.to_nat(n), Nil{})

def h(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      U32.mul(b2u(U32.is_eq(status, 200)), b2u(U32.is_eq(HTTP.x_len32(body), WANT_LEN())))

def creqs() -> List<&2, HTTP.Request>:
  [HTTP.Request{"GET", "/window", Nil{}, HTTP.body_flat(Nil{})}]

def client_score(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+total}:
      total

def client_side(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP.Response>> <- HTTP2.client.on_insecure(HOST(), port, oreqs())
    c : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~sum_h, HOST(), port, oreqs_n(CONC()))
    IO.pure(U32, U32.add(score_of(r), conc_score(c)))

def client_canned(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~h, HOST(), port, creqs())
    IO.pure(U32, client_score(r))

# --- the library server side ------------------------------------------

def big_h(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, fill(BODY(), 120)})

def server_side_lib(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~big_h, l, CERT(), KEY())
    return "up"

# --- the canned server side -------------------------------------------

def srv_sock(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

def srv_close(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  TLS.tls_close(s)

# Answers are out: a real H2 peer keeps the connection (it does not close
# without GOAWAY), so read until the client closes.
@unsafe
def srv_idle(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>) -> IO(Unit):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        srv_idle(1, got2, buf)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          TLS.tls_close(s1)
        case HTTP.GotOk{+frame, +buf2}:
          srv_idle(0, (s1, HTTP.GotOk{frame, buf2}), buf2)
    case _:
      (s9, g9) = got
      TLS.tls_close(s9)

def srv_idle_from(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      srv_idle(0, (s, HTTP.GotErr{0, "next"}), Nil{})

def srv_acked(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s, r) = m
  match r:
    case Fail{e}:
      (s, HTTP.GotErr{616, "tls io"})
    case Done{u}:
      (s, HTTP.GotErr{0, "next"})

# stage 0 waits for the request HEADERS (act 2), stage 1 waits for the
# connection WINDOW_UPDATE (act 3); anything else keeps reading.
def srv_is_head(+typ: U32) -> Bool:
  U32.is_eq(typ, HTTP2.x_t_headers())

def srv_is_wu(+typ: U32, +sid: U32) -> Bool:
  Bool.and(U32.is_eq(typ, HTTP2.x_t_wu()), U32.is_eq(sid, 0))

def srv_act(stage: U32, is_head: Bool, is_wu: Bool) -> U32:
  match stage is_head is_wu:
    case 0 True{} _:
      2
    case 1 _ True{}:
      3
    case _ _ _:
      0

# The loop: phase 0/1 read and classify, phase 2 acts on the classified
# frame (2 = answer the request head, 3 = the credit arrived), phase 3
# emits the three chunks one per step (left counts down) and then goes
# back to reading in stage 1.
@unsafe
def srv(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +typ: U32, +sid: U32, +stage: U32, +left: U32, act: U32) -> IO(Unit):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        srv(1, got2, buf, 0, 0, stage, left, 4)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          TLS.tls_close(s1)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2,+flen, +payload2}:
              srv(2, (s1, HTTP.GotOk{frame, buf2}), buf2, typ2, sid2, stage, left, srv_act(stage, srv_is_head(typ2), srv_is_wu(typ2, sid2)))
    case 2:
      match act:
        case 2:
          do IO<Unit>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(srv_sock(got), HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head_block())
            srv(3, srv_acked(sent), buf, 0, 0, 0, CHUNKS(), 4)
        case 3:
          do IO<Unit>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(srv_sock(got), HTTP2.x_t_data(), HTTP2.x_f_end_stream(), 1, cfill(TAIL()))
            srv_idle_from(sent)
        case _:
          srv(0, got, buf, typ, sid, stage, left, 4)
    case 3:
      match left:
        case 0:
          srv(0, got, buf, 0, 0, 1, 0, 4)
        case _:
          do IO<Unit>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(srv_sock(got), HTTP2.x_t_data(), 0, 1, cfill(CHUNK()))
            srv(3, srv_acked(sent), buf, 0, 0, 0, (left - 1 : U32), 4)
    case _:
      (s9, g9) = got
      TLS.tls_close(s9)

def srv_set(got: Socket & HTTP.Got, +buf: List<&2, U32>) -> IO(Unit):
  (s, g) = got
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    srv(0, srv_acked(sent), buf, 0, 0, 0, 0, 4)

@unsafe
def srv_pre(phase: U32, rs: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, +ok: U32, short: Bool) -> IO(Unit):
  match phase:
    case 0:
      (s0, r0) = rs
      match r0:
        case Fail{e}:
          TLS.tls_close(s0)
        case Done{+chunk}:
          +acc2 = List.append(&2, U32, acc, chunk)
          srv_pre(1, (s0, Done{chunk}), acc2, HTTP2.x_preface_ok(acc2), U32.is_lt(HTTP.x_len32(acc2), 24))
    case 1:
      (s1, r1) = rs
      match short:
        case True{}:
          do IO<Unit>:
            r2 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s1, 16384)
            srv_pre(0, r2, acc, 0, False{})
        case False{}:
          srv_pre(2, rs, acc, ok, short)
    case 2:
      (s2, r2) = rs
      match ok:
        case 1:
          srv_set((s2, HTTP.GotErr{0, "next"}), HTTP.x_drop32(24, acc))
        case _:
          do IO<Unit>:
            TLS.tls_close(s2)
    case _:
      (s9, r9) = rs
      TLS.tls_close(s9)

def srv_start(sock: Socket) -> IO(Unit):
  do IO<Unit>:
    r1 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(sock, 16384)
    srv_pre(0, r1, Nil{}, 0, False{})

def srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(Unit):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Unit, Unit{})
    case Done{sock}:
      srv_start(sock)

def server_side_canned(l: Listener) -> IO(String):
  do IO<String>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    x : Unit <- srv_conn(m)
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

def run_lib(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_lib(l))
    +score : U32 <- client_side(port)
    IO.pure(U32, score)

def run_canned(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_canned(l))
    +score : U32 <- client_canned(port)
    IO.pure(U32, score)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, PORT_LIB())
    b2 : Listener & U32 <- listen_any(32n, PORT_CANNED())
    +t1 : U32 <- run_lib(b1)
    +t2 : U32 <- run_canned(b2)
    +total : U32 = (t1 + t2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|8
