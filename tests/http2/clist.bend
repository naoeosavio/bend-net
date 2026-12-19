# Cenário A (cw, peso 5): dobra guarda janela e tamanho do peer no CliSt.
# Checa cw, piw, sid e segunda dobra. Puro, sem rede.
# Cenário B (piw, peso 4): cliente semeia upload da janela do peer.
# Primeiro upload 16384, segundo no máximo 1024. Vivo em um listener.
# Cenário C (send, peso 5): envio de um quadro obedece janela do chamador.
# Primeiro quadro tem CW bytes, ordem e fim provados. Vivo em um listener.
# Soma final 14. Um puro mais dois servidores em sequência.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def PORT() -> U32:
  18931

def SW_PORT() -> U32:
  18796

def CW() -> U32:
  12345

def CW1() -> U32:
  (CW() + 100 : U32)

def PIW() -> U32:
  1024

def PIW1() -> U32:
  (PIW() + 100 : U32)

def WIN() -> U32:
  1024

def BODY() -> U32:
  20000

def SW_BODY() -> U32:
  200

def SW_CW() -> U32:
  60

def SW_GRANT() -> U32:
  140

def BURST() -> U32:
  16384

def GRANT() -> U32:
  65535

def FUEL() -> Nat:
  128n

def NONE() -> U32:
  4294967295

def PREFACE_LEN() -> U32:
  24

def ACC_FIRST() -> U32:
  1

def ACC_ORDER() -> U32:
  2

def ACC_END() -> U32:
  4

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

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def st_new() -> HTTP.CliSt:
  HTTP.CliSt{1, HTTP2.x_tab.empty(), 65535, PIW()}

def cw_score() -> U32:
  +st : HTTP.CliSt = st_new()
  +st2 : HTTP.CliSt = HTTP2.client.loop.st_after(st, HTTP2.x_tab.empty(), CW(), PIW1())
  +st3 : HTTP.CliSt = HTTP2.client.loop.st_after(st2, HTTP2.x_tab.empty(), CW1(), PIW())
  +kept : Bool = U32.is_eq(HTTP2.client.loop.st_cw(st2), CW())
  +peer : Bool = U32.is_eq(HTTP2.client.loop.st_piw(st2), PIW1())
  +sid : Bool = U32.is_eq(HTTP2.client.loop.st_sid(st2), 3)
  +next : Bool = Bool.and(U32.is_eq(HTTP2.client.loop.st_cw(st3), CW1()), U32.is_eq(HTTP2.client.loop.st_sid(st3), 5))
  +back : Bool = U32.is_eq(HTTP2.client.loop.st_piw(st3), PIW())
  U32.add(b2u(kept), U32.add(b2u(peer), U32.add(b2u(sid), U32.add(b2u(next), b2u(back)))))

def is_seed_ok(+first: U32) -> Bool:
  Bool.and(U32.is_gt(first, 0), U32.is_le(first, WIN()))

def body_go(fuel: Nat, acc: List<&2, U32>) -> List<&2, U32>:
  match fuel:
    case 0n:
      acc
    case 1n+f:
      body_go(f, 97 <> acc)

def body() -> List<&2, U32>:
  body_go(U32.to_nat(BODY()), Nil{})

def post() -> HTTP.Request:
  HTTP.Request{"POST", "/up", Nil{}, HTTP.body_flat(body())}

def cli_close(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt) -> IO(Unit):
  (s, r, st) = got
  do IO<Unit>:
    x : Unit <- TLS.tls_close(s)
    IO.pure(Unit, Unit{})

def cli_second(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +port: U32) -> IO(Unit):
  (s, r, st) = got
  do IO<Unit>:
    got2 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTP2.client.request(s, st, HOST(), port, post())
    cli_close(got2)

def cli_first(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +port: U32) -> IO(Unit):
  match conn:
    case Fail{e}:
      IO.pure(Unit, Unit{})
    case Done{value}:
      (sock, st) = value
      do IO<Unit>:
        got : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTP2.client.request(sock, st, HOST(), port, post())
        cli_second(got, port)

def cli_go(+port: U32) -> IO(Unit):
  do IO<Unit>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    cli_first(conn, port)

def send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, sock_of(w))

def peer_set_pay() -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(WIN()))

def peer_answer(s: Socket, +sid: U32) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), sid, HTTP2.x_block([HTTP.Hdr{":status", "200"}]))
    IO.pure(Socket, sock_of(w))

def peer_grant(s: Socket, +sid: U32) -> IO(Socket):
  send1(s, HTTP2.x_t_wu(), 0, sid, HTTP.x_be32(GRANT()))

def peer_ack(s: Socket) -> IO(Socket):
  send1(s, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})

def peer_act_set(fresh: Bool) -> U32:
  match fresh:
    case True{}:
      1
    case False{}:
      0

def peer_act(+typ: U32, +flags: U32) -> U32:
  match typ:
    case 4:
      peer_act_set(U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), 0))
    case 0:
      2
    case 1:
      3
    case _:
      0

def peer_next(+e: U32) -> U32:
  match e:
    case 2:
      4
    case _:
      0

def first_go(fresh: Bool, +len: U32, +cur: U32) -> U32:
  match fresh:
    case True{}:
      len
    case False{}:
      cur

def first_of(is_me: Bool, +len: U32, +cur: U32) -> U32:
  first_go(Bool.and(is_me, U32.is_eq(cur, NONE())), len, cur)

def peer_bit(name: String, +bit: U32) -> IO(Unit):
  IO.print(String.append(name, String.append(" ", U32.show(bit))))

def peer_stop(s: Socket, +f1: U32, +f3: U32, +n: U32, +e: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +burst : U32 = b2u(U32.is_eq(f1, BURST()))
    +seed : U32 = b2u(is_seed_ok(f3))
    +whole : U32 = b2u(U32.is_eq(n, (BODY() + BODY() : U32)))
    +ended : U32 = b2u(U32.is_eq(e, 2))
    b1 : Unit <- peer_bit("burst", burst)
    b2 : Unit <- peer_bit("seed", seed)
    b3 : Unit <- peer_bit("body", whole)
    b4 : Unit <- peer_bit("end", ended)
    +total : U32 = U32.add(burst, U32.add(seed, U32.add(whole, ended)))
    w : Unit <- IO.print(U32.show(total))
    IO.pure(U32, total)

@unsafe
def peer_data(end: U32, fuel: Nat, s: Socket, +buf: List<&2, U32>, +f1: U32, +f3: U32, +n: U32, +e: U32, +sid: U32) -> IO(U32):
  match end:
    case 1:
      do IO<U32>:
        s2 : Socket <- peer_answer(s, sid)
        peer(peer_next(e), fuel, (s2, HTTP.GotErr{0, "next"}), buf, f1, f3, n, e, 0, 0, 0, Nil{}, 0, 4)
    case _:
      peer(0, fuel, (s, HTTP.GotErr{0, "next"}), buf, f1, f3, n, e, 0, 0, 0, Nil{}, 0, 4)

@unsafe
def peer(ph: U32, fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +f1: U32, +f3: U32, +n: U32, +e: U32, +typ: U32, +flags: U32, +sid: U32, +payload: List<&2, U32>, +end: U32, act: U32) -> IO(U32):
  match ph:
    case 0:
      match fuel:
        case 0n:
          (s0, g0) = got
          peer_stop(s0, f1, f3, n, e)
        case 1n+f:
          (s0, g0) = got
          do IO<U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
            peer(1, f, got2, buf, f1, f3, n, e, 0, 0, 0, Nil{}, 0, 4)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          peer_stop(s1, f1, f3, n, e)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2, +flen2, +payload2}:
              peer(2, fuel, (s1, HTTP.GotOk{frame, buf2}), buf2, f1, f3, n, e, typ2, flags2, sid2, payload2, end_flag(flags2), peer_act(typ2, flags2))
    case 2:
      match act:
        case 1:
          do IO<U32>:
            s2 : Socket <- peer_ack(s_of(got))
            peer(0, fuel, (s2, HTTP.GotErr{0, "next"}), buf, f1, f3, n, e, 0, 0, 0, Nil{}, 0, 4)
        case 2:
          +len : U32 = HTTP.x_len32(payload)
          +f1b : U32 = first_of(U32.is_eq(sid, 1), len, f1)
          +f3b : U32 = first_of(U32.is_eq(sid, 3), len, f3)
          +nb : U32 = (n + len : U32)
          +eb : U32 = (e + end : U32)
          peer_data(end, fuel, s_of(got), buf, f1b, f3b, nb, eb, sid)
        case 3:
          do IO<U32>:
            s3 : Socket <- peer_grant(s_of(got), sid)
            peer(0, fuel, (s3, HTTP.GotErr{0, "next"}), buf, f1, f3, n, e, 0, 0, 0, Nil{}, 0, 4)
        case _:
          peer(0, fuel, got, buf, f1, f3, n, e, 0, 0, 0, Nil{}, 0, 4)
    case _:
      (s9, g9) = got
      peer_stop(s9, f1, f3, n, e)

def s_of(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

def end_flag(+flags: U32) -> U32:
  U32.and(flags, HTTP2.x_f_end_stream())

@unsafe
def peer_app(r: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>) -> Socket & List<&2, U32>:
  match r:
    case (s, Fail{e}):
      (s, acc)
    case (s, Done{+chunk}):
      (s, List.append(&2, U32, acc, chunk))

def is_pre_whole(+acc: List<&2, U32>) -> Bool:
  U32.is_ge(HTTP.x_len32(acc), PREFACE_LEN())

@unsafe
def peer_pre(fuel: Nat, got: Socket & List<&2, U32>) -> IO(Socket & List<&2, U32>):
  match got:
    case (s, +acc):
      peer_pre_go(fuel, is_pre_whole(acc), s, acc)

@unsafe
def peer_pre_go(fuel: Nat, whole: Bool, s: Socket, +acc: List<&2, U32>) -> IO(Socket & List<&2, U32>):
  match fuel whole:
    case _ True{}:
      IO.pure(Socket & List<&2, U32>, (s, HTTP.x_drop32(PREFACE_LEN(), acc)))
    case 0n _:
      IO.pure(Socket & List<&2, U32>, (s, acc))
    case 1n+f _:
      do IO<Socket & List<&2, U32>>:
        r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s, 16384)
        peer_pre(f, peer_app(r, acc))

def peer_go(pre: Socket & List<&2, U32>) -> IO(U32):
  (sock, acc) = pre
  peer(0, FUEL(), (sock, HTTP.GotErr{0, "next"}), acc, NONE(), NONE(), 0, 0, 0, 0, 0, Nil{}, 0, 4)

def peer_conn(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        s1 : Socket <- send1(sock, HTTP2.x_t_settings(), 0, 0, peer_set_pay())
        pre : Socket & List<&2, U32> <- peer_pre(64n, (s1, Nil{}))
        peer_go(pre)

def peer_side(l: Listener) -> IO(U32):
  do IO<U32>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    peer_conn(m)

def piw_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, cli_go(port))
    +score : U32 <- peer_side(l)
    return score

def list_nil(xs: List<&2, U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      False{}

@unsafe
def sw_body_go(+n: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0:
      acc
    case _:
      sw_body_go((n - 1 : U32), U32.and((n - 1 : U32), 255) <> acc)

def snd_body() -> List<&2, U32>:
  sw_body_go(SW_BODY(), Nil{})

def bytes_go(+pay: List<&2, U32>, +i: U32) -> Bool:
  match pay:
    case Nil{}:
      True{}
    case +h <> t:
      Bool.and(U32.is_eq(h, U32.and(i, 255)), bytes_go(t, (i + 1 : U32)))

def bytes_ok(+pay: List<&2, U32>, +i: U32) -> Bool:
  bytes_go(pay, i)

def is_end(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream())

def seed_ok(+seed: List<&2, U32>) -> Bool:
  match seed:
    case Nil{}:
      True{}
    case _:
      +len : U32 = HTTP2.x_frame.len3(HTTP2.x_frame_of.at_i(seed, 0), HTTP2.x_frame_of.at_i(seed, 1), HTTP2.x_frame_of.at_i(seed, 2))
      +typ : U32 = HTTP2.x_frame_of.at_i(seed, 3)
      Bool.and(U32.is_eq(typ, HTTP2.x_t_settings()), U32.is_eq(HTTP.x_len32(seed), (9 + len : U32)))

def snd_end(sent: Socket & Result<&1, &1, U32 & String, Unit> & List<&2, U32>, +cw: U32) -> IO(U32):
  (s, r, seed) = sent
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +cw_ok : Bool = U32.is_eq(cw, 0)
    IO.pure(U32, U32.add(b2u(cw_ok), b2u(seed_ok(seed))))

@unsafe
def snd_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    +sent : Socket & Result<&1, &1, U32 & String, Unit> & List<&2, U32> & U32 & U32 <-
      HTTP2.x_send_data_start(sock, 1, snd_body(), SW_CW(), HTTP2.x_init_window(), HTTP2.x_init_window(), Nil{}, 0)
    snd_end(HTTP2.httpx.sent3(sent), HTTP2.httpx.sent_cw(sent))

def snd_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      snd_go(sock)

def snd_side(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <-
      HTTP2.client.conn_insecure(HOST(), port)
    snd_conn(conn)

def sw_data_bits(+flags: U32, +pay: List<&2, U32>, +total: U32) -> U32:
  +len : U32 = HTTP.x_len32(pay)
  +end : Bool = is_end(flags)
  +first : Bool = U32.is_eq(total, 0)
  +first_ok : Bool = Bool.and(U32.is_eq(len, SW_CW()), Bool.not(end))
  +order_ok : Bool = bytes_ok(pay, total)
  +last_ok : Bool = Bool.and(end, U32.is_eq((total + len : U32), SW_BODY()))
  +first_bits : U32 = weigh(Bool.and(first, first_ok), ACC_FIRST())
  U32.or(first_bits, U32.or(weigh(order_ok, ACC_ORDER()), weigh(last_ok, ACC_END())))

def sw_acc_of_frame(+acc: U32, +typ: U32, +flags: U32, +pay: List<&2, U32>, +total: U32) -> U32:
  match typ:
    case 0:
      U32.or(acc, sw_data_bits(flags, pay, total))
    case _:
      acc

def sw_total_of(+total: U32, +typ: U32, +pay: List<&2, U32>) -> U32:
  match typ:
    case 0:
      (total + HTTP.x_len32(pay) : U32)
    case _:
      total

def sw_frame_end(+typ: U32, +flags: U32) -> Bool:
  match typ:
    case 0:
      is_end(flags)
    case _:
      False{}

def sw_next_ph_go(done: Bool) -> U32:
  match done:
    case True{}:
      2
    case False{}:
      0

def sw_close0(s: Socket) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    IO.pure(U32, 0)

def sw_peer_stop(s: Socket, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +bits : U32 = U32.add(b2u(bit_ok(acc, ACC_FIRST())), U32.add(b2u(bit_ok(acc, ACC_ORDER())), b2u(bit_ok(acc, ACC_END()))))
    IO.pure(U32, bits)

@unsafe
def sw_peer_read(ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, done: Bool, acc: U32) -> IO(U32):
  match ph:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        sw_peer_read(1, got2, buf, total, done, acc)
    case 1:
      (+s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          sw_peer_stop(s1, acc)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
              do IO<U32>:
                +c2 : U32 = sw_acc_of_frame(acc, typ, flags, payload, total)
                +t2 : U32 = sw_total_of(total, typ, payload)
                +d2 : Bool = Bool.or(done, sw_frame_end(typ, flags))
                sw_peer_read(sw_next_ph_go(d2), (s1, HTTP.GotOk{frame, buf2}), buf2, t2, d2, c2)
    case _:
      (s9, g9) = got
      sw_peer_stop(s9, acc)

def sw_peer_set(s: Socket, +rest: List<&2, U32>) -> IO(U32):
  do IO<U32>:
    w1 : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(s, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    w2 : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(sock_of(w1), HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(SW_GRANT()))
    sw_peer_read(0, (sock_of(w2), HTTP.GotErr{0, "next"}), rest, 0, False{}, 0)

@unsafe
def sw_peer_pre(phase: U32, rs: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, ok: U32, short: Bool) -> IO(U32):
  match phase:
    case 0:
      (s0, r0) = rs
      match r0:
        case Fail{e}:
          sw_close0(s0)
        case Done{+chunk}:
          +acc2 = List.append(&2, U32, acc, chunk)
          sw_peer_pre(1, (s0, Done{chunk}), acc2, HTTP2.x_preface_ok(acc2), U32.is_lt(HTTP.x_len32(acc2), 24))
    case 1:
      (s1, r1) = rs
      match short:
        case True{}:
          do IO<U32>:
            r2 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s1, 16384)
            sw_peer_pre(0, r2, acc, 0, False{})
        case False{}:
          sw_peer_pre(2, rs, acc, ok, short)
    case 2:
      (s2, r2) = rs
      match ok:
        case 1:
          sw_peer_set(s2, HTTP.x_drop32(24, acc))
        case _:
          sw_close0(s2)
    case _:
      (s9, r9) = rs
      sw_close0(s9)

def sw_peer_conn(r: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match r:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        r1 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(sock, 16384)
        sw_peer_pre(0, r1, Nil{}, 0, False{})

def sw_peer_acc(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  (l, r) = m
  sw_peer_conn(r)

def sw_peer_go(l: Listener) -> IO(U32):
  do IO<U32>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    sw_peer_acc(m)

def maybe_u32(m: Maybe<&1, U32>) -> U32:
  match m:
    case None{}:
      0
    case Some{value}:
      value

def chan_bits(chan: Chan(U32)) -> IO(U32):
  do IO<U32>:
    m : Maybe<&1, U32> <- Chan.recv(U32, chan)
    IO.pure(U32, maybe_u32(m))

def sw_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(U32) <- IO.fork(U32, snd_side(port))
    +peer_bits : U32 <- sw_peer_go(l)
    +snd_bits : U32 <- chan_bits(chan)
    IO.pure(U32, U32.add(peer_bits, snd_bits))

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

def main() -> IO(U32):
  do IO<U32>:
    +pure : U32 = cw_score()
    b1 : Listener & U32 <- listen_any(32n, PORT())
    +s1 : U32 <- piw_run(b1)
    b2 : Listener & U32 <- listen_any(32n, SW_PORT())
    +s2 : U32 <- sw_run(b2)
    +total : U32 = U32.add(pure, U32.add(s1, s2))
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|14
