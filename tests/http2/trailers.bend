# io (trailers): trailer blocks on the H2 wire.
#
# Canned server, three accepts on one port, lib client:
#   scen 0 (weight 1): HEADERS(:status 200, no END_HEADERS) +
#     CONTINUATION(END_HEADERS|END_STREAM) — a fragmented head that
#     closes the response with an empty body.
#   scen 1 (weight 1): HEADERS(:status 200), DATA("hi", no END_STREAM)
#     and a fragmented trailer — the shape node puts on the wire when
#     the trailer block does not fit one frame.
#   scen 2 (weight 1): HEADERS(:status 200), DATA("hi", no END_STREAM)
#     and HEADERS(x-sum, END_HEADERS|END_STREAM). Before the fix the
#     trailer decoded to status 0, replaced the stored head and turned
#     into the answer; now the stored head and body ride out.
# Library server (concurrent, echo 200), two peers on one port:
#   scen 3 (weight 2): raw peer sends HEADERS, DATA, trailer with
#     END_STREAM — the lane answers the request; then HEADERS with
#     content-length 1 and 4 DATA bytes — the lane answers RST_STREAM 1
#     (RFC 9113 section 8.1.2.6) and never calls the handler.
#   scen 4 (weight 3): lib peer uploads 100 bytes with content-length
#     200 plus a trailer — the lane answers RST_STREAM 1 on stream 1
#     and 200 on stream 3, and never runs the handler for stream 1.
# Golden 8.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_CANNED() -> U32:
  18563

def PORT_LIB() -> U32:
  18652

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def HI() -> List<&2, U32>:
  [104, 105]

# Head block: :status 200 only, so the response head is a real head.
def head_hdrs() -> List<&2, HTTP.Hdr>:
  [HTTP.Hdr{":status", "200"}]

# Trailer block: no pseudo-header at all, the shape that decodes to
# status 0 and used to be mistaken for a head.
def trailer_hdrs() -> List<&2, HTTP.Hdr>:
  [HTTP.Hdr{"x-sum", "3"}]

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

# --- canned server: one shape per connection ---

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

# scen 0 tail: CONTINUATION completes the head and closes the response.
def srv_head_cont(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_cont(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, head_rest())
        srv_idle_from(sent)

# scen 1 tail: fragmented trailer, END_STREAM on the CONTINUATION.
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

def srv_data(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_data(), 0, 1, HI())
        srv_tr_frag(sent)

# scen 2 tail: single-frame trailer with END_STREAM.
def srv_tr_single(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, HTTP2.x_block(trailer_hdrs()))
        srv_idle_from(sent)

# scen 2 body: DATA without END_STREAM (the trailer ends it).
def srv_data_single(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_data(), 0, 1, HI())
        srv_tr_single(sent)

# scen 2 head: the response head.
def srv_head_single(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, HTTP2.x_block(head_hdrs()))
        srv_data_single(sent)

# The answer on the request HEADERS: fragmented head only (scen 0),
# head + body + fragmented trailer (scen 1), head + body + trailer
# (scen 2).
def srv_answer(sock: Socket, scen: U32) -> IO(Unit):
  match scen:
    case 0:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), 0, 1, head_first())
        srv_head_cont(sent)
    case 1:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head_block())
        srv_data(sent)
    case _:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, HTTP2.x_block(head_hdrs()))
        srv_head_single(sent)

def srv_is_request(+typ: U32) -> Bool:
  U32.is_eq(typ, HTTP2.x_t_headers())

def srv_act(is_req: Bool) -> U32:
  match is_req:
    case True{}:
      2
    case False{}:
      0

def srv_sock(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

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

def srv_acked(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s2, r) = sent
  match r:
    case Fail{e}:
      (s2, HTTP.GotErr{616, "tls io"})
    case Done{u}:
      (s2, HTTP.GotErr{0, "next"})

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

# Three accepts, one per scenario, in client call order: the client dials
# the next connection only after the previous exchange is answered and
# closed, so the backlog holds it until this loop comes back.
def srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>, +scen: U32) -> IO(Listener):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Listener, l)
    case Done{sock}:
      do IO<Listener>:
        x : Unit <- srv_start(sock, scen)
        return l

def server_side_canned(l: Listener) -> IO(String):
  do IO<String>:
    m0 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    l1 : Listener <- srv_conn(m0, 0)
    m1 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l1, CERT(), KEY())
    l2 : Listener <- srv_conn(m1, 1)
    m2 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l2, CERT(), KEY())
    l3 : Listener <- srv_conn(m2, 2)
    return "up"

# --- canned clients: one request per connection ---

def score(r: Result<&1, &1, U32 & String, HTTP.Response>, +want: List<&2, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP.Response{+status, +headers, +body}:
          U32.mul(b2u(U32.is_eq(status, 200)), HTTP.x_eq(body, want))

def client_exch(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +want: List<&2, U32>) -> IO(U32):
  (s, r, st) = got
  do IO<U32>:
    +sc : U32 = score(r, want)
    x : Unit <- TLS.tls_close(s)
    return sc

def client_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +port: U32, +path: String, +want: List<&2, U32>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      do IO<U32>:
        got : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTP2.client.request(sock, st, HOST(), port, HTTP.Request{"GET", path, Nil{}, HTTP.body_flat(Nil{})})
        client_exch(got, want)

def client_req(+port: U32, +path: String, +want: List<&2, U32>) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    client_conn(conn, port, path, want)

# --- library server: echo 200, both peers sequential ---

def ok_h(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, Nil{}})

def server_side_lib(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~ok_h, l, CERT(), KEY())
    return "up"

# --- raw peer: trailer tail, then length mismatch ---

def head_flags() -> U32:
  HTTP2.x_f_end_headers()

def trailers() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{"x-trail", "1"}])

def req_fields(with_cl: Bool) -> List<&2, HTTP.Hdr>:
  match with_cl:
    case True{}:
      [HTTP.Hdr{":method", "POST"}, HTTP.Hdr{":scheme", "https"}, HTTP.Hdr{":path", "/"}, HTTP.Hdr{"content-length", "1"}]
    case False{}:
      [HTTP.Hdr{":method", "POST"}, HTTP.Hdr{":scheme", "https"}, HTTP.Hdr{":path", "/"}]

def req_block(with_cl: Bool) -> List<&2, U32>:
  HTTP2.x_block(req_fields(with_cl))

def data_frame(flags: U32) -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_data(), flags, 1, [116, 101, 115, 116])

def headers_frame(flags: U32, block: List<&2, U32>) -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_headers(), flags, 1, block)

def settings_frame() -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_settings(), 0, 0, Nil{})

def END_STREAM() -> U32:
  1

def END_HEADERS() -> U32:
  4

def RST() -> U32:
  3

def PROTOCOL() -> U32:
  1

# scen 3a: head, body byte-free open, then trailers that end the request.
def wire0() -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_preface(), List.append(&2, U32, settings_frame(), List.append(&2, U32, headers_frame(head_flags(), req_block(False{})), List.append(&2, U32, data_frame(0), headers_frame((END_HEADERS() + END_STREAM() : U32), trailers())))))

# scen 3b: a content-length that the body does not match.
def wire1() -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_preface(), List.append(&2, U32, settings_frame(), List.append(&2, U32, headers_frame(head_flags(), req_block(True{})), data_frame(END_STREAM()))))

def is_answer(frame: HTTP.Frame) -> Bool:
  match frame:
    case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
      Bool.and(U32.is_eq(typ, HTTP2.x_t_headers()), U32.is_eq(sid, 1))

def is_reset(frame: HTTP.Frame) -> Bool:
  match frame:
    case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
      Bool.and(U32.is_eq(typ, RST()), Bool.and(U32.is_eq(sid, 1), U32.is_eq(HTTP2.x_be32_rd(payload), PROTOCOL())))

def goal_hit(goal: U32, frame: HTTP.Frame) -> Bool:
  match goal:
    case 0:
      is_answer(frame)
    case _:
      is_reset(frame)

def hit_go(hit: Bool, score: U32) -> U32:
  match hit:
    case True{}:
      1
    case False{}:
      score

def goal_of(goal: U32) -> U32:
  match goal:
    case 0:
      1
    case _:
      2

def hit_phase(hit: Bool) -> U32:
  match hit:
    case True{}:
      3
    case False{}:
      0

# Reads frames until the goal frame arrives or the peer closes.
@unsafe
def scan(phase: U32, +goal: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +score: U32) -> IO(U32):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        scan(1, goal, got2, buf, score)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          do IO<U32>:
            x : Unit <- TLS.tls_close(s1)
            IO.pure(U32, score)
        case HTTP.GotOk{+frame, +buf2}:
          +hit : Bool = goal_hit(goal, frame)
          +score2 : U32 = hit_go(hit, score)
          scan(hit_phase(hit), goal, (s1, HTTP.GotOk{frame, buf2}), buf2, score2)
    case _:
      (s9, g9) = got
      do IO<U32>:
        x : Unit <- TLS.tls_close(s9)
        IO.pure(U32, score)

def run_goal(sock: Socket, +goal: U32) -> IO(U32):
  do IO<U32>:
    got : Socket & HTTP.Got <- HTTP2.x_read_frame(sock, Nil{})
    scan(0, goal, got, Nil{}, 0)

def send_go(sent: Socket & Result<&1, &1, U32 & String, Unit>, +goal: U32) -> IO(U32):
  (s, r) = sent
  match r:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{u}:
      run_goal(s, goal)

def wire_of(goal: U32) -> List<&2, U32>:
  match goal:
    case 0:
      wire0()
    case _:
      wire1()

def dialed(m: Result<&1, &1, U32 & String, Socket>, +goal: U32) -> IO(U32):
  match m:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(sock, wire_of(goal))
        send_go(w, goal)

def client_raw(+port: U32) -> IO(U32):
  do IO<U32>:
    m0 : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(HOST(), port)
    +a : U32 <- dialed(m0, 0)
    m1 : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(HOST(), port)
    +b : U32 <- dialed(m1, 1)
    IO.pure(U32, (a + b : U32))

# --- lib peer: over-long body plus trailer ---

# Bits da resposta: 200 na 1 (ausente), RST 1 na 1, 200 na 3.
def ACC_FIRST() -> U32:
  1

def ACC_RST() -> U32:
  2

def ACC_SECOND() -> U32:
  4

def WANT_ALL() -> U32:
  (ACC_RST() + ACC_SECOND() : U32)

def weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0

def bit_ok(+acc: U32, +bit: U32) -> Bool:
  U32.is_eq(U32.and(acc, bit), bit)

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def fill_go(+n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      fill_go(p, b, b <> acc)

def fill(+n: U32, +b: U32) -> List<&2, U32>:
  fill_go(U32.to_nat(n), b, Nil{})

def head_full() -> List<&2, U32>:
  HTTP2.client.req.block(HOST(), PORT_LIB(), "POST", "/up", [HTTP.Hdr{"content-length", "200"}])

def head_plain() -> List<&2, U32>:
  HTTP2.client.req.block(HOST(), PORT_LIB(), "GET", "/b", Nil{})

def len_trailer() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{"x-t", "1"}])

def send_hblock(sock: Socket, +sid: U32, +flags: U32, +blk: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), flags, sid, blk)
    IO.pure(Socket, sock_of(sent))

def send_data(sock: Socket, +sid: U32, +body: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_data(), 0, sid, body)
    IO.pure(Socket, sock_of(sent))

def is_200_go(dec: Result<&1, &1, U32 & String, HTTP.Head & HTTP.Tab>) -> Bool:
  match dec:
    case Fail{e}:
      False{}
    case Done{(+head, t)}:
      match head:
        case HTTP.Head{+status, +headers}:
          U32.is_eq(status, 200)

def is_200(+pay: List<&2, U32>) -> Bool:
  is_200_go(HTTP2.x_resp.decode(pay, HTTP2.x_tab.empty()))

def head_bits(+sid: U32, +pay: List<&2, U32>) -> U32:
  U32.or(weigh(Bool.and(U32.is_eq(sid, 1), is_200(pay)), ACC_FIRST()), weigh(Bool.and(U32.is_eq(sid, 3), is_200(pay)), ACC_SECOND()))

def rst_bits(+sid: U32, +pay: List<&2, U32>) -> U32:
  weigh(Bool.and(U32.is_eq(sid, 1), U32.is_eq(HTTP2.x_be32_rd(pay), 1)), ACC_RST())

def frame_bits(+typ: U32, +flags: U32, +sid: U32, +flen: U32, +pay: List<&2, U32>) -> U32:
  match typ:
    case 3:
      rst_bits(sid, pay)
    case 1:
      head_bits(sid, pay)
    case _:
      0

def drain_have(+acc: U32, +want: U32) -> Bool:
  U32.is_eq(U32.and(acc, want), want)

def drain_pick(done: Bool) -> U32:
  match done:
    case True{}:
      2
    case False{}:
      0

def drain(fuel: Nat, ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +want: U32, +acc: U32) ->
  IO(Socket & U32):
  match fuel ph:
    case 0n _:
      (s0, g0) = got
      IO.pure(Socket & U32, (s0, acc))
    case 1n+f 0:
      (s0, g0) = got
      do IO<Socket & U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        drain(f, 1, got2, buf, want, acc)
    case 1n+f 2:
      (s2, g2) = got
      IO.pure(Socket & U32, (s2, acc))
    case 1n+f _:
      (s, g) = got
      match g:
        case HTTP.GotErr{code, msg}:
          IO.pure(Socket & U32, (s, acc))
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +pay}:
              +acc2 : U32 = U32.or(acc, frame_bits(typ, flags, sid, flen, pay))
              drain(f, drain_pick(drain_have(acc2, want)), (s, HTTP.GotErr{0, "next"}), buf2, want, acc2)
    case _ _:
      (s9, g9) = got
      IO.pure(Socket & U32, (s9, acc))

def peer_stop(s: Socket, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +total : U32 = U32.add(weigh(bit_ok(acc, ACC_RST()), 1), U32.add(weigh(bit_ok(acc, ACC_SECOND()), 1), weigh(Bool.not(bit_ok(acc, ACC_FIRST())), 1)))
    IO.pure(U32, total)

def peer_end(drained: Socket & U32) -> IO(U32):
  match drained:
    case (s5, acc):
      peer_stop(s5, acc)

def peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_hblock(sock, 1, 4, head_full())
    s2 : Socket <- send_data(s1, 1, fill(100, 97))
    s3 : Socket <- send_hblock(s2, 1, 5, len_trailer())
    s4 : Socket <- send_hblock(s3, 3, 5, head_plain())
    drained : Socket & U32 <- drain(32n, 0, (s4, HTTP.GotErr{0, "next"}), Nil{}, WANT_ALL(), 0)
    peer_end(drained)

def peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      peer_go(sock)

def peer_lib(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    peer_conn(conn)

# --- drivers ---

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

def run_canned(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_canned(l))
    +s0 : U32 <- client_req(port, "/empty", Nil{})
    +s1 : U32 <- client_req(port, "/trailer", HI())
    +s2 : U32 <- client_req(port, "/trailer", HI())
    IO.pure(U32, (s0 + s1 + s2 : U32))

def run_lib(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side_lib(l))
    +r : U32 <- client_raw(port)
    +q : U32 <- peer_lib(port)
    IO.pure(U32, (r + q : U32))

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, PORT_CANNED())
    b2 : Listener & U32 <- listen_any(32n, PORT_LIB())
    +t1 : U32 <- run_canned(b1)
    +t2 : U32 <- run_lib(b2)
    +total : U32 = (t1 + t2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|8
