# io (trailers_lanes): a trailer block must not become the answer
# on the streaming and concurrent lanes.
#
# Two canned servers, sequential scenarios:
#   scen 1 (weight 1+1): streaming lane, two connections — a plain
#     trailer and a fragmented trailer. The handler cancels a head with
#     :status 0; the body closes with total 2 and fins 1 per connection.
#   scen 2 (weight 2): concurrent lane, one connection with two
#     requests (sids 1, 3) — plain and fragmented trailers answered
#     after both requests are read. One point per 200 + "hi" echo.
# Golden 4.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_STREAM() -> U32:
  18564

def PORT_CONC() -> U32:
  18565

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def HI() -> List<&2, U32>:
  [104, 105]

def head_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":status", "200"}])

def trailer_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{"x-sum", "3"}])

# Blocks are split at 6 bytes to force the CONTINUATION path.
def head_first() -> List<&2, U32>:
  HTTP.x_take32(6, head_block())

def head_rest() -> List<&2, U32>:
  HTTP.x_drop32(6, head_block())

def trailer_first() -> List<&2, U32>:
  HTTP.x_take32(6, trailer_block())

def trailer_rest() -> List<&2, U32>:
  HTTP.x_drop32(6, trailer_block())

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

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

def srv_acked(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s2, r) = sent
  match r:
    case Fail{e}:
      (s2, HTTP.GotErr{616, "tls io"})
    case Done{u}:
      (s2, HTTP.GotErr{0, "next"})

def srv_sock(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

# --- scen 1: the streaming lane, two connections ---

def h_status(status: U32) -> HTTP.StreamOut:
  match status:
    case 0:
      HTTP.StreamCancel{}
    case _:
      HTTP.StreamContinue{}

def h_stream(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  match ev:
    case HTTP.StreamHead{head}:
      match head:
        case HTTP.Head{status, headers}:
          h_status(status)
    case HTTP.StreamData{chunk, fin}:
      HTTP.StreamContinue{}

def score_counts(counts: U32 & U32) -> U32:
  (total, fins) = counts
  b2u(Bool.and(U32.is_eq(total, 2), U32.is_eq(fins, 1)))

def score_stream(r: Result<&1, &1, U32 & String, U32 & U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{counts}:
      score_counts(counts)

def client_stream(+port: U32) -> IO(U32):
  do IO<U32>:
    r1 : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.once_insecure(~h_stream, HOST(), port, "GET", "/trailer", Nil{}, Nil{})
    r2 : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.once_insecure(~h_stream, HOST(), port, "GET", "/trailer-cont", Nil{}, Nil{})
    +s1 : U32 = score_stream(r1)
    +s2 : U32 = score_stream(r2)
    IO.pure(U32, (s1 + s2 : U32))

# scen 0 tail: trailer in one HEADERS frame, END_STREAM closes it.
def srv_tr_plain(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, trailer_block())
        srv_idle_from(sent)

def srv_data_plain(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_data(), 0, 1, HI())
        srv_tr_plain(sent)

# scen 1 tail: trailer HEADERS (no END_HEADERS) + CONTINUATION.
def srv_tr_cont(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_cont(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, trailer_rest())
        srv_idle_from(sent)

def srv_tr_frag(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), 0, 1, trailer_first())
        srv_tr_cont(sent)

def srv_data_frag(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_data(), 0, 1, HI())
        srv_tr_frag(sent)

def srv_head_cont(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_cont(), HTTP2.x_f_end_headers(), 1, head_rest())
        srv_data_frag(sent)

# The answer on the request HEADERS: complete head first (scen 0) or
# fragmented head first (scen 1).
def srv_answer(sock: Socket, scen: U32) -> IO(Unit):
  match scen:
    case 0:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head_block())
        srv_data_plain(sent)
    case _:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), 0, 1, head_first())
        srv_head_cont(sent)

def srv_is_request(+typ: U32) -> Bool:
  U32.is_eq(typ, HTTP2.x_t_headers())

def srv_act(is_req: Bool) -> U32:
  match is_req:
    case True{}:
      2
    case False{}:
      0

# Frame budget loop: read until the request HEADERS shows up, then answer.
@unsafe
def srv(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +typ: U32, +scen: U32, act: U32) -> IO(Unit):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        srv(1, got2, buf, 0, scen, 4)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          TLS.tls_close(s1)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2,+flen, +payload2}:
              srv(2, (s1, HTTP.GotOk{frame, buf2}), buf2, typ2, scen, srv_act(srv_is_request(typ2)))
    case 2:
      match act:
        case 2:
          srv_answer(srv_sock(got), scen)
        case _:
          srv(0, got, buf, typ, scen, 4)
    case _:
      (s9, g9) = got
      TLS.tls_close(s9)

def srv_set(got: Socket & HTTP.Got) -> IO(Socket & HTTP.Got):
  (s, g) = got
  do IO<Socket & HTTP.Got>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    IO.pure(Socket & HTTP.Got, srv_acked(sent))

# The client preface is not a frame: consume its 24 bytes first, then
# hand the leftover to the frame loop.
@unsafe
def srv_pre(phase: U32, rs: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, +ok: U32, short: Bool, +scen: U32) -> IO(Unit):
  match phase:
    case 0:
      (s0, r0) = rs
      match r0:
        case Fail{e}:
          TLS.tls_close(s0)
        case Done{+chunk}:
          +acc2 = List.append(&2, U32, acc, chunk)
          srv_pre(1, (s0, Done{chunk}), acc2, HTTP2.x_preface_ok(acc2), U32.is_lt(HTTP.x_len32(acc2), 24), scen)
    case 1:
      (s1, r1) = rs
      match short:
        case True{}:
          do IO<Unit>:
            r2 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s1, 16384)
            srv_pre(0, r2, acc, 0, False{}, scen)
        case False{}:
          srv_pre(2, rs, acc, ok, short, scen)
    case 2:
      (s2, r2) = rs
      match ok:
        case 1:
          do IO<Unit>:
            got : Socket & HTTP.Got <- srv_set((s2, HTTP.GotErr{0, "next"}))
            srv(0, got, HTTP.x_drop32(24, acc), 0, scen, 4)
        case _:
          do IO<Unit>:
            TLS.tls_close(s2)
    case _:
      (s9, r9) = rs
      TLS.tls_close(s9)

def srv_start(sock: Socket, +scen: U32) -> IO(Unit):
  do IO<Unit>:
    r1 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(sock, 16384)
    srv_pre(0, r1, Nil{}, 0, False{}, scen)

# Two accepts, one per scenario, in client call order.
def srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>, +scen: U32) -> IO(Listener):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Listener, l)
    case Done{sock}:
      do IO<Listener>:
        x : Unit <- srv_start(sock, scen)
        return l

def server_side_stream(l: Listener) -> IO(String):
  do IO<String>:
    m0 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    l1 : Listener <- srv_conn(m0, 0)
    m1 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l1, CERT(), KEY())
    l2 : Listener <- srv_conn(m1, 1)
    return "up"

# --- scen 2: the concurrent lane, one connection ---

def h_conc(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(body, HI()), 1)))

def creqs() -> List<&2, HTTP.Request>:
  [HTTP.Request{"POST", "/trailer", Nil{}, HTTP.body_flat(HI())}, HTTP.Request{"POST", "/trailer-cont", Nil{}, HTTP.body_flat(HI())}]

def client_conc_score(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+total}:
      total

def client_conc(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~h_conc, HOST(), port, creqs())
    IO.pure(U32, client_conc_score(r))

# sid 3 tail: fragmented trailer, its END_STREAM on the CONTINUATION.
def c_srv_tr3_cont(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_cont(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 3, trailer_rest())
        srv_idle_from(sent)

def c_srv_tr3(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), 0, 3, trailer_first())
        c_srv_tr3_cont(sent)

def c_srv_data3(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_data(), 0, 3, HI())
        c_srv_tr3(sent)

def c_srv_head3_cont(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_cont(), HTTP2.x_f_end_headers(), 3, head_rest())
        c_srv_data3(sent)

# sid 3 head goes out fragmented; it is the handover from the sid 1 chain.
def c_srv_head3(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), 0, 3, head_first())
        c_srv_head3_cont(sent)

# sid 1 tail: complete trailer, then hand over to the sid 3 chain.
def c_srv_tr1(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, trailer_block())
        c_srv_head3(sent)

def c_srv_data1(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_data(), 0, 1, HI())
        c_srv_tr1(sent)

def c_srv_answer(sock: Socket) -> IO(Unit):
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head_block())
    c_srv_data1(sent)

def c_srv_ack(got: Socket & HTTP.Got) -> IO(Socket & HTTP.Got):
  (s, g) = got
  do IO<Socket & HTTP.Got>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})
    IO.pure(Socket & HTTP.Got, srv_acked(sent))

def c_srv_pinged(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s2, r) = sent
  match r:
    case Fail{e}:
      (s2, HTTP.GotErr{616, "tls io"})
    case Done{u}:
      (s2, HTTP.GotErr{0, "next"})

def c_srv_ping(got: Socket & HTTP.Got, +payload: List<&2, U32>) -> IO(Socket & HTTP.Got):
  (s, g) = got
  do IO<Socket & HTTP.Got>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_ping(), HTTP2.x_f_ack(), 0, payload)
    IO.pure(Socket & HTTP.Got, c_srv_pinged(sent))

def c_srv_is_settings_ack(+typ: U32, +flags: U32) -> Bool:
  Bool.and(U32.is_eq(typ, HTTP2.x_t_settings()), U32.is_eq(flags, 1))

def c_srv_is_settings(+typ: U32) -> Bool:
  U32.is_eq(typ, HTTP2.x_t_settings())

def c_srv_is_data_end(+typ: U32, +end: U32) -> Bool:
  Bool.and(U32.is_eq(typ, HTTP2.x_t_data()), U32.is_eq(end, 1))

def c_srv_act_data(is_end: Bool) -> U32:
  match is_end:
    case True{}:
      2
    case False{}:
      0

def c_srv_act_mid(is_set: Bool, +typ: U32, +end: U32) -> U32:
  match is_set:
    case True{}:
      1
    case False{}:
      c_srv_act_data(c_srv_is_data_end(typ, end))

def c_srv_act_go(is_ack: Bool, +typ: U32, +flags: U32, +end: U32) -> U32:
  match is_ack:
    case True{}:
      0
    case False{}:
      c_srv_act_mid(c_srv_is_settings(typ), typ, end)

def c_srv_act(+typ: U32, +flags: U32, +end: U32) -> U32:
  c_srv_act_go(c_srv_is_settings_ack(typ, flags), typ, flags, end)

# Frame loop: ack SETTINGS, count the two DATA END_STREAM frames, then
# answer both sids. stage 0 is "no request complete yet", stage 1 is
# "one in, keep reading".
@unsafe
def c_srv(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +typ: U32, +flags: U32, +sid: U32, +payload: List<&2, U32>, +end: U32, act: U32, +stage: U32) -> IO(Unit):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        c_srv(1, got2, buf, 0, 0, 0, Nil{}, 0, 4, stage)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          TLS.tls_close(s1)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2,+flen, +payload2}:
              c_srv(2, (s1, HTTP.GotOk{frame, buf2}), buf2, typ2, flags2, sid2, payload2, U32.and(flags2, HTTP2.x_f_end_stream()), c_srv_act(typ2, flags2, U32.and(flags2, HTTP2.x_f_end_stream())), stage)
    case 2:
      match act:
        case 1:
          do IO<Unit>:
            got2 : Socket & HTTP.Got <- c_srv_ack(got)
            c_srv(0, got2, buf, 0, 0, 0, Nil{}, 0, 4, stage)
        case 2:
          match stage:
            case 0:
              c_srv(0, got, buf, typ, flags, sid, payload, 0, 4, 1)
            case _:
              c_srv_answer(srv_sock(got))
        case _:
          c_srv(3, got, buf, typ, flags, sid, payload, end, 4, stage)
    case 3:
      match typ:
        case 6:
          do IO<Unit>:
            gotp : Socket & HTTP.Got <- c_srv_ping(got, payload)
            c_srv(0, gotp, buf, 0, 0, 0, Nil{}, 0, 4, stage)
        case _:
          c_srv(0, got, buf, 0, 0, 0, Nil{}, 0, 4, stage)
    case _:
      (s9, g9) = got
      TLS.tls_close(s9)

def c_srv_set(got: Socket & HTTP.Got, +buf: List<&2, U32>) -> IO(Unit):
  (s, g) = got
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    c_srv(0, srv_acked(sent), buf, 0, 0, 0, Nil{}, 0, 4, 0)

@unsafe
def c_srv_pre(phase: U32, rs: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, +ok: U32, short: Bool) -> IO(Unit):
  match phase:
    case 0:
      (s0, r0) = rs
      match r0:
        case Fail{e}:
          TLS.tls_close(s0)
        case Done{+chunk}:
          +acc2 = List.append(&2, U32, acc, chunk)
          c_srv_pre(1, (s0, Done{chunk}), acc2, HTTP2.x_preface_ok(acc2), U32.is_lt(HTTP.x_len32(acc2), 24))
    case 1:
      (s1, r1) = rs
      match short:
        case True{}:
          do IO<Unit>:
            r2 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s1, 16384)
            c_srv_pre(0, r2, acc, 0, False{})
        case False{}:
          c_srv_pre(2, rs, acc, ok, short)
    case 2:
      (s2, r2) = rs
      match ok:
        case 1:
          c_srv_set((s2, HTTP.GotErr{0, "next"}), HTTP.x_drop32(24, acc))
        case _:
          do IO<Unit>:
            TLS.tls_close(s2)
    case _:
      (s9, r9) = rs
      TLS.tls_close(s9)

def c_srv_start(sock: Socket) -> IO(Unit):
  do IO<Unit>:
    r1 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(sock, 16384)
    c_srv_pre(0, r1, Nil{}, 0, False{})

def c_srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(Unit):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Unit, Unit{})
    case Done{sock}:
      c_srv_start(sock)

def server_side_conc(l: Listener) -> IO(String):
  do IO<String>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    x : Unit <- c_srv_conn(m)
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

def run_stream(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_stream(l))
    +score : U32 <- client_stream(port)
    IO.pure(U32, score)

def run_conc(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_conc(l))
    +score : U32 <- client_conc(port)
    IO.pure(U32, score)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, PORT_STREAM())
    b2 : Listener & U32 <- listen_any(32n, PORT_CONC())
    +t1 : U32 <- run_stream(b1)
    +t2 : U32 <- run_conc(b2)
    +total : U32 = (t1 + t2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|4
