# Caminhos de erro H2: goaway/rst tipados vivos, reset concorrente, GOAWAY em fechada e formas puras.
# Quatro cenarios em sequencia, um harness so.
# - Goaway (goaway): canned com 6 cenarios (GOAWAY incompleto 502, REFUSED 503,
#   RST 503, irmao invisivel, stream 503, batch 502). 6 pontos.
# - ConcRst (conc_rst): canned manda RST na aberta (502 CANCEL) e na estranha
#   (502 slot mismatch). 2 pontos.
# - ClosedRst (closed_rst): HEADERS em stream fechada responde GOAWAY 5; peer
#   ve 200 + GOAWAY 5 + fim. 3 pontos.
# - Rst (rst): formas puras (cls, mine/foreign, payloads, last/retry/status,
#   nomes). 43 vetores viram 1 ponto.
# Golden 12 = 6 + 2 + 3 + 1.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def GO_PORT() -> U32:
  18574

def CR_PORT() -> U32:
  18550

def CL_PORT() -> U32:
  18955

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def NO_ERROR() -> U32:
  0

def REFUSED_STREAM() -> U32:
  7

def CANCELLED() -> U32:
  8

def NOT_PROCESSED() -> U32:
  503

def MAYBE_PROCESSED() -> U32:
  502

def CANCEL() -> U32:
  8

def OPENED_SID() -> U32:
  1

def STRANGE_SID() -> U32:
  3

def ACC_FIRST() -> U32:
  1

def ACC_GOWAY() -> U32:
  2

def ACC_CLOSED() -> U32:
  4

def WANT1() -> U32:
  ACC_FIRST()

def WANT_ALL() -> U32:
  (WANT1() + ACC_GOWAY() + ACC_CLOSED() : U32)

def HFLAGS() -> U32:
  (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32)

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0

def bit_ok(+acc: U32, +bit: U32) -> Bool:
  U32.is_eq(U32.and(acc, bit), bit)

def req(path: String) -> HTTP.Request:
  HTTP.Request{"GET", path, Nil{}, HTTP.body_flat(Nil{})}

def cr_req() -> HTTP.Request:
  HTTP.Request{"GET", "/rst", Nil{}, HTTP.body_flat(Nil{})}

def head_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":status", "200"}])

def cl_head_block() -> List<&2, U32>:
  HTTP2.client.req.block(HOST(), CL_PORT(), "GET", "/a", Nil{})

def end_flags() -> U32:
  (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32)

def fail_eq(e: U32 & String, +code: U32, +msg: String) -> U32:
  (c, m) = e
  U32.mul(b2u(U32.is_eq(c, code)), b2u(String.eq(m, msg)))

def want_resp(r: Result<&1, &1, U32 & String, HTTP.Response>, +code: U32, +msg: String) -> U32:
  match r:
    case Fail{e}:
      fail_eq(e, code, msg)
    case Done{resp}:
      0

def want_stream(r: Result<&1, &1, U32 & String, U32 & U32>, +code: U32, +msg: String) -> U32:
  match r:
    case Fail{e}:
      fail_eq(e, code, msg)
    case Done{counts}:
      0

def want_total(r: Result<&1, &1, U32 & String, U32>, +code: U32, +msg: String) -> U32:
  match r:
    case Fail{e}:
      fail_eq(e, code, msg)
    case Done{+total}:
      0

def resp_ok(r: HTTP.Response) -> U32:
  match r:
    case HTTP.Response{+status, +headers, +body}:
      b2u(U32.is_eq(status, 200))

def batch_score(r: Result<&1, &1, U32 & String, List<&2, HTTP.Response>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+rs}:
      match rs:
        case Nil{}:
          0
        case r1 <> t1:
          match t1:
            case Nil{}:
              0
            case r2 <> _:
              U32.mul(resp_ok(r1), resp_ok(r2))

def sh(ev: HTTP.StreamEv) -> HTTP.StreamOut:
  match ev:
    case HTTP.StreamHead{head}:
      HTTP.StreamContinue{}
    case HTTP.StreamData{chunk, fin}:
      HTTP.StreamContinue{}

def sc(resp: HTTP.Response) -> U32:
  resp_ok(resp)

def cr_sc(resp: HTTP.Response) -> U32:
  0

def score_opened(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      fail_eq(e, 502, "rst_stream CANCEL(8)")
    case Done{counts}:
      0

def score_unopened(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      fail_eq(e, 502, "slot mismatch")
    case Done{counts}:
      0

def score_by(+scen: U32, r: Result<&1, &1, U32 & String, U32>) -> U32:
  match scen:
    case 0:
      score_opened(r)
    case _:
      score_unopened(r)

def client_go(r: Result<&1, &1, U32 & String, U32>, +scen: U32) -> IO(U32):
  IO.pure(U32, score_by(scen, r))

def client(+port: U32) -> IO(U32):
  do IO<U32>:
    r0 : Result<&1, &1, U32 & String, HTTP.Response> <- HTTP2.client.once_insecure(HOST(), port, req("/g1"))
    r1 : Result<&1, &1, U32 & String, HTTP.Response> <- HTTP2.client.once_insecure(HOST(), port, req("/g0"))
    r2 : Result<&1, &1, U32 & String, HTTP.Response> <- HTTP2.client.once_insecure(HOST(), port, req("/r7"))
    r3 : Result<&1, &1, U32 & String, List<&2, HTTP.Response>> <- HTTP2.client.on_insecure(HOST(), port, [req("/a"), req("/b")])
    r4 : Result<&1, &1, U32 & String, U32 & U32> <- HTTP2.client.stream.once_insecure(~sh, HOST(), port, "GET", "/sg", Nil{}, Nil{})
    r5 : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~sc, HOST(), port, [req("/c")])
    +s0 : U32 = want_resp(r0, MAYBE_PROCESSED(), "goaway NO_ERROR(0) last=1 sid=1")
    +s1 : U32 = want_resp(r1, NOT_PROCESSED(), "goaway REFUSED_STREAM(7) last=0 sid=1")
    +s2 : U32 = want_resp(r2, NOT_PROCESSED(), "rst_stream REFUSED_STREAM(7)")
    +s3 : U32 = batch_score(r3)
    +s4 : U32 = want_stream(r4, NOT_PROCESSED(), "goaway REFUSED_STREAM(7) last=0 sid=1")
    +s5 : U32 = want_total(r5, MAYBE_PROCESSED(), "goaway NO_ERROR(0) last=1 sid=1")
    IO.pure(U32, (s0 + s1 + s2 + s3 + s4 + s5 : U32))

def cr_client(+port: U32, +scen: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~cr_sc, HOST(), port, [cr_req()])
    client_go(r, scen)

def rst_sid(+scen: U32) -> U32:
  match scen:
    case 0:
      OPENED_SID()
    case _:
      STRANGE_SID()

def srv_sock(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

def srv_acked(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s2, r) = sent
  match r:
    case Fail{e}:
      (s2, HTTP.GotErr{616, "tls io"})
    case Done{u}:
      (s2, HTTP.GotErr{0, "next"})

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

def srv_go_after_head(m: Socket & Result<&1, &1, U32 & String, Unit>, +last: U32, +code: U32) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_goaway(s, last, code)
        srv_idle_from(sent)

def srv_answer(sock: Socket, +scen: U32) -> IO(Unit):
  match scen:
    case 0:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head_block())
        srv_go_after_head(sent, 1, NO_ERROR())
    case 2:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_rst(sock, 1, REFUSED_STREAM())
        srv_idle_from(sent)
    case 5:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_goaway(sock, 1, NO_ERROR())
        srv_idle_from(sent)
    case _:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_goaway(sock, 0, REFUSED_STREAM())
        srv_idle_from(sent)

def srv_is_head(+typ: U32) -> Bool:
  U32.is_eq(typ, HTTP2.x_t_headers())

def srv_act(is_head: Bool, +scen: U32, +stage: U32) -> U32:
  match is_head scen stage:
    case True{} 3 0:
      3
    case True{} 3 _:
      4
    case True{} _ _:
      2
    case False{} _ _:
      0

@unsafe
def srv(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +typ: U32, +scen: U32, +stage: U32, act: U32) -> IO(Unit):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        srv(1, got2, buf, 0, scen, stage, 4)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          TLS.tls_close(s1)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2,+flen, +payload2}:
              srv(2, (s1, HTTP.GotOk{frame, buf2}), buf2, typ2, scen, stage, srv_act(srv_is_head(typ2), scen, stage))
    case 2:
      match act:
        case 2:
          srv_answer(srv_sock(got), scen)
        case 3:
          do IO<Unit>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(srv_sock(got), HTTP2.x_t_headers(), end_flags(), 1, head_block())
            srv(0, srv_acked(sent), buf, 0, scen, 1, 4)
        case 4:
          do IO<Unit>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_rst(srv_sock(got), 1, NO_ERROR())
            srv(3, srv_acked(sent), buf, 0, scen, 2, 4)
        case _:
          srv(0, got, buf, typ, scen, stage, 4)
    case 3:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(srv_sock(got), HTTP2.x_t_headers(), end_flags(), 3, head_block())
        srv_idle_from(sent)
    case _:
      (s9, g9) = got
      TLS.tls_close(s9)

def srv_set(got: Socket & HTTP.Got, +rest: List<&2, U32>, +scen: U32) -> IO(Unit):
  (s, g) = got
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    srv(0, srv_acked(sent), rest, 0, scen, 0, 4)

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
          srv_set((s2, HTTP.GotErr{0, "next"}), HTTP.x_drop32(24, acc), scen)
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

def srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>, +scen: U32) -> IO(Listener):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Listener, l)
    case Done{sock}:
      do IO<Listener>:
        x : Unit <- srv_start(sock, scen)
        return l

def server_side(l: Listener) -> IO(String):
  do IO<String>:
    m0 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    l1 : Listener <- srv_conn(m0, 0)
    m1 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l1, CERT(), KEY())
    l2 : Listener <- srv_conn(m1, 1)
    m2 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l2, CERT(), KEY())
    l3 : Listener <- srv_conn(m2, 2)
    m3 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l3, CERT(), KEY())
    l4 : Listener <- srv_conn(m3, 3)
    m4 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l4, CERT(), KEY())
    l5 : Listener <- srv_conn(m4, 4)
    m5 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l5, CERT(), KEY())
    l6 : Listener <- srv_conn(m5, 5)
    return "up"

def sent_sock(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

@unsafe
def cr_srv_idle(got: Socket & HTTP.Got) -> IO(Unit):
  (s, g) = got
  match g:
    case HTTP.GotErr{code, msg}:
      TLS.tls_close(s)
    case HTTP.GotOk{+frame, +buf2}:
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s, buf2)
        cr_srv_idle(got2)

def cr_srv_idle_from(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s, Nil{})
        cr_srv_idle(got2)

@unsafe
def cr_srv_pre_app(r: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>) -> Socket & List<&2, U32>:
  match r:
    case (s, Fail{e}):
      (s, acc)
    case (s, Done{+chunk}):
      (s, List.append(&2, U32, acc, chunk))

def cr_srv_pre_whole(+acc: List<&2, U32>) -> Bool:
  U32.is_ge(HTTP.x_len32(acc), 24)

@unsafe
def cr_srv_pre(fuel: Nat, got: Socket & List<&2, U32>) -> IO(Socket & List<&2, U32>):
  match got:
    case (s, +acc):
      cr_srv_pre_go(fuel, cr_srv_pre_whole(acc), s, acc)

@unsafe
def cr_srv_pre_go(fuel: Nat, whole: Bool, s: Socket, +acc: List<&2, U32>) -> IO(Socket & List<&2, U32>):
  match fuel whole:
    case _ True{}:
      IO.pure(Socket & List<&2, U32>, (s, HTTP.x_drop32(24, acc)))
    case 0n _:
      IO.pure(Socket & List<&2, U32>, (s, acc))
    case 1n+f _:
      do IO<Socket & List<&2, U32>>:
        r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s, 16384)
        cr_srv_pre(f, cr_srv_pre_app(r, acc))

def cr_srv_go_after(pre: Socket & List<&2, U32>, +scen: U32) -> IO(Unit):
  (s0, +rest) = pre
  do IO<Unit>:
    set : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(s0, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    rst : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_rst(sent_sock(set), rst_sid(scen), CANCEL())
    cr_srv_idle_from(rst)

def cr_srv_go(sock: Socket, +scen: U32) -> IO(Unit):
  do IO<Unit>:
    pre : Socket & List<&2, U32> <- cr_srv_pre(64n, (sock, Nil{}))
    cr_srv_go_after(pre, scen)

def cr_srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>, +scen: U32) -> IO(Listener):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Listener, l)
    case Done{sock}:
      do IO<Listener>:
        x : Unit <- cr_srv_go(sock, scen)
        return l

def server(l: Listener) -> IO(String):
  do IO<String>:
    m0 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    l1 : Listener <- cr_srv_conn(m0, 0)
    m1 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l1, CERT(), KEY())
    l2 : Listener <- cr_srv_conn(m1, 1)
    return "up"

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def send_head(sock: Socket, +sid: U32) -> IO(Socket):
  do IO<Socket>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HFLAGS(), sid, cl_head_block())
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
  weigh(Bool.and(U32.is_eq(sid, 1), is_200(pay)), ACC_FIRST())

def goway_bits(+sid: U32, +pay: List<&2, U32>) -> U32:
  weigh(Bool.and(U32.is_eq(sid, 0), U32.is_eq(HTTP2.x_be32_rd(HTTP.x_drop32(4, pay)), 5)), ACC_GOWAY())

def frame_bits(+typ: U32, +flags: U32, +sid: U32, +flen: U32, +pay: List<&2, U32>) -> U32:
  match typ:
    case 7:
      goway_bits(sid, pay)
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
          IO.pure(Socket & U32, (s, U32.or(acc, ACC_CLOSED())))
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +pay}:
              +acc2 : U32 = U32.or(acc, frame_bits(typ, flags, sid, flen, pay))
              drain(f, drain_pick(drain_have(acc2, want)), (s, HTTP.GotErr{0, "next"}), buf2, want, acc2)

def peer_stop(s: Socket, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +total : U32 = U32.add(weigh(bit_ok(acc, ACC_FIRST()), 1), U32.add(weigh(bit_ok(acc, ACC_GOWAY()), 1), weigh(bit_ok(acc, ACC_CLOSED()), 1)))
    IO.pure(U32, total)

def peer_end(drained: Socket & U32) -> IO(U32):
  match drained:
    case (s5, acc):
      peer_stop(s5, acc)

def peer_mid(drained: Socket & U32) -> IO(U32):
  match drained:
    case (s3, acc1):
      do IO<U32>:
        s4 : Socket <- send_head(s3, 1)
        drained2 : Socket & U32 <- drain(24n, 0, (s4, HTTP.GotErr{0, "next"}), Nil{}, WANT_ALL(), acc1)
        peer_end(drained2)

def peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_head(sock, 1)
    drained : Socket & U32 <- drain(24n, 0, (s1, HTTP.GotErr{0, "next"}), Nil{}, WANT1(), 0)
    peer_mid(drained)

def peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      peer_go(sock)

def peer(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    peer_conn(conn)

def ok_h(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, Nil{}})

def cl_server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~ok_h, l, CERT(), KEY())
    return "up"

def bytes_eq_go(acc: U32, same: Bool) -> U32:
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
      bytes_eq_go(bytes_eq(t1, t2), U32.is_eq(h1, h2))
    case _ _:
      0

def cls_go(frame: HTTP.Frame) -> U32:
  match frame:
    case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
      HTTP2.x_cls(typ, sid, flags, payload)

def cls(frame: HTTP.Frame) -> U32:
  cls_go(frame)

def v_rst() -> U32:
  b2u(U32.is_eq(HTTP2.httpx.cls_fix(cls(HTTP.Frame{3, 0, 1, 0, [0, 0, 0, 8]}), 0), 2))

def v_goaway() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{7, 0, 0, 0, [0, 0, 0, 3, 0, 0, 0, 0]}), 5))

def v_ping() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{6, 0, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]}), 4))

def v_settings_ack() -> U32:
  b2u(U32.is_eq(HTTP2.httpx.cls_fix(cls(HTTP.Frame{4, 1, 0, 0, Nil{}}), 1), 0))

def v_cont() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{9, 0, 1, 0, [1, 2, 3]}), 8))

def v_rst_sid0() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{3, 0, 0, 0, [0, 0, 0, 8]}), 0))

def v_cont_sid0() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{9, 0, 0, 0, [1, 2, 3]}), 0))

def v_wu_ok() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{8, 0, 0, 0, [0, 0, 0, 1]}), 7))

def v_wu_zero() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{8, 0, 0, 0, [0, 0, 0, 0]}), 9))

def v_wu_short() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{8, 0, 0, 0, [0, 0, 1]}), 9))

def v_wu_long() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{8, 0, 0, 0, [0, 0, 0, 1, 0]}), 9))

def v_wu_reserved_bit() -> U32:
  b2u(U32.is_eq(cls(HTTP.Frame{8, 0, 0, 0, [255, 255, 255, 255]}), 9))

def v_mine_rst() -> U32:
  b2u(U32.is_eq(HTTP2.client.route.mine.cls(cls(HTTP.Frame{3, 0, 1, 0, [0, 0, 0, 8]}), 1, 1), 2))

def v_mine_data() -> U32:
  b2u(U32.is_eq(HTTP2.client.route.mine.cls(cls(HTTP.Frame{0, 1, 1, 0, [104, 105]}), 1, 1), 6))

def v_foreign_data() -> U32:
  b2u(U32.is_eq(HTTP2.client.route.mine.cls(cls(HTTP.Frame{0, 1, 3, 0, [104, 105]}), 3, 1), 0))

def v_foreign_rst() -> U32:
  b2u(U32.is_eq(HTTP2.client.route.mine.cls(cls(HTTP.Frame{3, 0, 3, 0, [0, 0, 0, 8]}), 3, 1), 0))

def v_rst_pay() -> U32:
  bytes_eq(HTTP.x_be32(8), [0, 0, 0, 8])

def v_goaway_pay() -> U32:
  bytes_eq(HTTP2.x_send_goaway.pay(3, 1), [0, 0, 0, 3, 0, 0, 0, 1])

def go_pay() -> List<&2, U32>:
  [0, 0, 0, 3, 0, 0, 0, 0]

def go_r_pay() -> List<&2, U32>:
  [128, 0, 0, 3, 0, 0, 0, 0]

def go_short() -> List<&2, U32>:
  [0, 0, 0, 3]

def v_goaway_last() -> U32:
  (b2u(U32.is_eq(HTTP2.x_goaway.last(go_pay()), 3))
    + b2u(U32.is_eq(HTTP2.x_goaway.last(go_r_pay()), 3))
    + b2u(U32.is_eq(HTTP2.x_goaway.code(go_pay()), 0)) : U32)

def v_goaway_verdict() -> U32:
  (b2u(Bool.not(HTTP2.x_goaway.retry(go_pay(), 1)))
    + b2u(HTTP2.x_goaway.retry(go_pay(), 5))
    + b2u(U32.is_eq(HTTP2.x_goaway.status(go_pay(), 1), 502))
    + b2u(U32.is_eq(HTTP2.x_goaway.status(go_pay(), 5), 503)) : U32)

def v_goaway_reason() -> U32:
  b2u(String.eq(HTTP2.x_goaway.reason(go_pay(), 1), "goaway NO_ERROR(0) last=3 sid=1"))

def v_goaway_short() -> U32:
  (b2u(U32.is_eq(HTTP2.x_goaway.last(go_short()), 4294967295))
    + b2u(U32.is_eq(HTTP2.x_goaway.code(go_short()), 6))
    + b2u(U32.is_eq(HTTP2.x_goaway.status(go_short(), 1), 502))
    + b2u(String.eq(HTTP2.x_goaway.reason(go_short(), 1), "goaway FRAME_SIZE_ERROR(6) short sid=1")) : U32)

def v_rst_verdict() -> U32:
  (b2u(U32.is_eq(HTTP2.x_rst.code([0, 0, 0, 7]), 7))
    + b2u(HTTP2.x_rst.retry([0, 0, 0, 7]))
    + b2u(U32.is_eq(HTTP2.x_rst.status([0, 0, 0, 7]), 503))
    + b2u(String.eq(HTTP2.x_rst.reason([0, 0, 0, 7]), "rst_stream REFUSED_STREAM(7)"))
    + b2u(Bool.not(HTTP2.x_rst.retry([0, 0, 0, 8])))
    + b2u(U32.is_eq(HTTP2.x_rst.status([0, 0, 0, 8]), 502))
    + b2u(String.eq(HTTP2.x_rst.reason([0, 0, 0, 8]), "rst_stream CANCEL(8)")) : U32)

def v_rst_short() -> U32:
  (b2u(U32.is_eq(HTTP2.x_rst.code([0, 0, 0, 7, 0]), 6))
    + b2u(U32.is_eq(HTTP2.x_rst.status([0, 0, 0, 7, 0]), 502)) : U32)

def v_err_name() -> U32:
  (b2u(String.eq(HTTP2.x_h2_err.name(0), "NO_ERROR"))
    + b2u(String.eq(HTTP2.x_h2_err.name(7), "REFUSED_STREAM"))
    + b2u(String.eq(HTTP2.x_h2_err.name(99), "UNKNOWN"))
    + b2u(String.eq(HTTP2.x_h2_err.text(8), "CANCEL(8)")) : U32)

def rst_pass() -> U32:
  +total : U32 = (v_rst() + v_goaway() + v_ping() + v_settings_ack() + v_cont()
    + v_rst_sid0() + v_cont_sid0() + v_wu_ok() + v_wu_zero() + v_wu_short()
    + v_wu_long() + v_wu_reserved_bit() + v_mine_rst() + v_mine_data()
    + v_foreign_data() + v_rst_pay() + v_goaway_pay() + v_foreign_rst()
    + v_goaway_last() + v_goaway_verdict() + v_goaway_reason()
    + v_goaway_short() + v_rst_verdict() + v_rst_short() + v_err_name() : U32)
  b2u(U32.is_eq(total, 43))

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

def run(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +a : U32 <- client(port)
    +total : U32 = (a : U32)
    return total

def run_bound(b: Listener & U32) -> IO(U32):
  (l, port) = b
  run(l, port)

def cr_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server(l))
    +a : U32 <- cr_client(port, 0)
    +c : U32 <- cr_client(port, 1)
    +total : U32 = (a + c : U32)
    return total

def cl_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, cl_server_side(l))
    +score : U32 <- peer(port)
    return score

def main() -> IO(U32):
  do IO<U32>:
    bgo : Listener & U32 <- listen_any(32n, GO_PORT())
    bcr : Listener & U32 <- listen_any(32n, CR_PORT())
    bcl : Listener & U32 <- listen_any(32n, CL_PORT())
    +a : U32 <- run_bound(bgo)
    +c : U32 <- cr_run(bcr)
    +d : U32 <- cl_run(bcl)
    +r : U32 = rst_pass()
    +total : U32 = (a + c + d + r : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|12
