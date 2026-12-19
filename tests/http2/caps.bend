# Cenário A (stream, peso 3): servidor anuncia cap 128 e recusa o 129º stream.
# Checa SETTINGS, RST_STREAM 7 e resposta 200. Sem concessão extra.
# Cenário B (conc, peso 16): lote lê preface do peer antes de enviar.
# Seis checagens puras mais três execuções vivas em um listener.
# Soma final 19. Dois servidores em sequência, bases PORT distintas.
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
  18547

def CONC_PORT() -> U32:
  18971

def CAP() -> Nat:
  128n

def REFUSED_SID() -> U32:
  257

def REFUSED() -> U32:
  7

def ACC_RST() -> U32:
  1

def ACC_RESP() -> U32:
  2

def FUEL() -> Nat:
  16n

def CONC_FUEL() -> Nat:
  256n

def CAP_LOW() -> U32:
  2

def CAP_HIGH() -> U32:
  100

def BATCH() -> U32:
  3

def WIN_SMALL() -> U32:
  16384

def BODY() -> U32:
  20000

def PREFACE_LEN() -> U32:
  24

def STAGE_LOW() -> U32:
  0

def STAGE_HIGH() -> U32:
  1

def STAGE_BODY() -> U32:
  2

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def settings_bytes() -> List<&2, U32>:
  [0, 2, 0, 0, 0, 0, 0, 3, 0, 0, 0, 128, 0, 4, 0, 0, 255, 255, 0, 5, 0, 0, 64, 0]

def settings_ok() -> U32:
  b2u(U32.is_eq(HTTP.x_eq(HTTP2.x_settings_initial_pay(), settings_bytes()), 1))

def head_send(fuel: Nat, m: Socket & Result<&1, &1, U32 & String, Unit>, +sid: U32) ->
  IO(Socket & Result<&1, &1, U32 & String, Unit>):
  match fuel:
    case 0n:
      IO.pure(Socket & Result<&1, &1, U32 & String, Unit>, m)
    case 1n+p:
      (s, r) = m
      match r:
        case Fail{e}:
          IO.pure(Socket & Result<&1, &1, U32 & String, Unit>, (s, Fail{e}))
        case Done{u}:
          do IO<Socket & Result<&1, &1, U32 & String, Unit>>:
            sent : Socket & Result<&1, &1, U32 & String, Unit> <-
              HTTP2.x_send_frame(s, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), sid,
                HTTP2.client.req.block(HOST(), PORT(), "GET", "/cap", Nil{}))
            head_send(p, sent, (sid + 2 : U32))

def head_cap(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Socket & Result<&1, &1, U32 & String, Unit>):
  (s, r) = m
  match r:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, Unit>, (s, Fail{e}))
    case Done{u}:
      HTTP2.x_send_frame(s, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), REFUSED_SID(),
        HTTP2.client.req.block(HOST(), PORT(), "GET", "/cap", Nil{}))

def head_alive(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Socket & Result<&1, &1, U32 & String, Unit>):
  (s, r) = m
  match r:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, Unit>, (s, Fail{e}))
    case Done{u}:
      HTTP2.x_send_frame(s, HTTP2.x_t_data(), HTTP2.x_f_end_stream(), 1, Nil{})

def sent_seed(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s, r) = m
  match r:
    case Fail{(code, msg)}:
      (s, HTTP.GotErr{code, msg})
    case Done{u}:
      (s, HTTP.GotErr{0, "next"})

def next_phase(is_done: Bool) -> U32:
  match is_done:
    case True{}:
      2
    case False{}:
      0

def acc_full() -> U32:
  (ACC_RST() + ACC_RESP() : U32)

def is_full(+acc: U32) -> Bool:
  U32.is_eq(U32.and(acc, acc_full()), acc_full())

def score_of(+acc: U32) -> U32:
  U32.add(b2u(U32.is_eq(U32.and(acc, ACC_RST()), ACC_RST())), b2u(U32.is_eq(U32.and(acc, ACC_RESP()), ACC_RESP())))

def rst_ok(+typ: U32, +sid: U32, +payload: List<&2, U32>) -> U32:
  U32.mul(b2u(U32.is_eq(typ, HTTP2.x_t_rst())), U32.mul(b2u(U32.is_eq(sid, REFUSED_SID())), b2u(U32.is_eq(HTTP2.x_rst.code(payload), REFUSED()))))

def resp_ok(dec: Result<&1, &1, U32 & String, HTTP.Head & HTTP.Tab>) -> U32:
  match dec:
    case Fail{e}:
      0
    case Done{value}:
      match value:
        case (head, tab):
          match head:
            case HTTP.Head{+status, +headers}:
              b2u(U32.is_eq(status, 200))

def acc_add(+acc: U32, +typ: U32, +sid: U32, +payload: List<&2, U32>) -> U32:
  match typ:
    case 3:
      (acc + rst_ok(typ, sid, payload) : U32)
    case 1:
      (acc + resp_ok(HTTP2.x_resp.decode(payload, HTTP2.x_tab.empty())) : U32)
    case _:
      acc

def stop_at(got: Socket & HTTP.Got, +acc: U32) -> Socket & U32:
  (s, g) = got
  (s, acc)

def peer_read(fuel: Nat, ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +acc: U32) ->
  IO(Socket & U32):
  match fuel:
    case 0n:
      IO.pure(Socket & U32, stop_at(got, acc))
    case 1n+p:
      match ph:
        case 0:
          (s0, g0) = got
          do IO<Socket & U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
            peer_read(p, 1, got2, buf, acc)
        case 1:
          (s1, g1) = got
          match g1:
            case HTTP.GotErr{code, msg}:
              IO.pure(Socket & U32, stop_at(got, acc))
            case HTTP.GotOk{+frame, +buf2}:
              match frame:
                case HTTP.Frame{+typ, +flags, +sid,+flen, +payload}:
                  +acc2 : U32 = U32.or(acc, acc_add(acc, typ, sid, payload))
                  peer_read(p, next_phase(is_full(acc2)), (s1, HTTP.GotOk{frame, buf2}), buf2, acc2)
        case _:
          (s9, g9) = got
          IO.pure(Socket & U32, stop_at(got, acc))

def peer_done(m: Socket & U32, +settings: U32) -> IO(U32):
  (s, +acc) = m
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    return U32.add(settings, score_of(acc))

def peer_go(m: Socket & Result<&1, &1, U32 & String, Unit>, +settings: U32) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      peer_done((s, 0), settings)
    case Done{u}:
      do IO<U32>:
        got : Socket & HTTP.Got <- HTTP2.x_read_frame(s, Nil{})
        res : Socket & U32 <- peer_read(FUEL(), 1, got, Nil{}, 0)
        peer_done(res, settings)

def peer_start(sock: Socket) -> IO(U32):
  do IO<U32>:
    +settings : U32 = settings_ok()
    opened : Socket & Result<&1, &1, U32 & String, Unit> <-
      head_send(CAP(), (sock, Done{Unit{}}), 1)
    capped : Socket & Result<&1, &1, U32 & String, Unit> <- head_cap(opened)
    alive : Socket & Result<&1, &1, U32 & String, Unit> <- head_alive(capped)
    peer_go(alive, settings)

def peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      peer_start(sock)

def peer(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    peer_conn(conn)

def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

def server(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~echo, l, CERT(), KEY())
    return "up"

def run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server(l))
    +score : U32 <- peer(port)
    return score

def cap_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(3), HTTP.x_be32(v))

def win_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v))

def pure_score() -> U32:
  +read : U32 = b2u(U32.is_eq(HTTP2.x_settings.mcs_of(cap_pay(CAP_LOW()), HTTP2.x_max_streams()), CAP_LOW()))
  +win : U32 = b2u(U32.is_eq(HTTP2.x_settings.iw_of(win_pay(WIN_SMALL()), HTTP2.x_init_window()), WIN_SMALL()))
  +low : U32 = b2u(U32.is_eq(HTTP2.client_conc.hold(CAP_LOW()), CAP_LOW()))
  +high : U32 = b2u(U32.is_eq(HTTP2.client_conc.hold(4096), HTTP2.x_max_streams()))
  +over : U32 = b2u(Bool.not(HTTP2.client_conc.fits(BATCH(), CAP_LOW())))
  +fits : U32 = b2u(HTTP2.client_conc.fits(BATCH(), CAP_HIGH()))
  U32.add(read, U32.add(win, U32.add(low, U32.add(high, U32.add(over, fits)))))

def one_req() -> HTTP.Request:
  HTTP.Request{"GET", "/x", Nil{}, HTTP.body_flat(Nil{})}

def reqs_go(fuel: Nat, +acc: List<&2, HTTP.Request>) -> List<&2, HTTP.Request>:
  match fuel:
    case 0n:
      acc
    case 1n+f:
      reqs_go(f, one_req() <> acc)

def reqs() -> List<&2, HTTP.Request>:
  reqs_go(U32.to_nat(BATCH()), Nil{})

def body_go(fuel: Nat, +acc: List<&2, U32>) -> List<&2, U32>:
  match fuel:
    case 0n:
      acc
    case 1n+f:
      body_go(f, 97 <> acc)

def uploads() -> List<&2, HTTP.Request>:
  HTTP.Request{"POST", "/up", Nil{}, HTTP.body_flat(body_go(U32.to_nat(BODY()), Nil{}))} <> Nil{}

def one_resp(resp: HTTP.Response) -> U32:
  1

def cli_first(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      match e:
        case (code, msg):
          b2u(U32.is_eq(code, 503))
    case Done{u}:
      0

def cli_second(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+total}:
      b2u(U32.is_eq(total, BATCH()))

def cli_third(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+total}:
      b2u(U32.is_eq(total, 1))

def cli_go(+port: U32) -> IO(U32):
  do IO<U32>:
    low : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~one_resp, HOST(), port, reqs())
    +b1 : U32 = cli_first(low)
    high : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~one_resp, HOST(), port, reqs())
    +b2 : U32 = cli_second(high)
    up : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~one_resp, HOST(), port, uploads())
    IO.pure(U32, U32.add(b1, U32.add(b2, cli_third(up))))

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, sock_of(w))

def peer_answer(s: Socket, +sid: U32) -> IO(Socket):
  send1(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), sid, HTTP2.x_block([HTTP.Hdr{":status", "200"}]))

def peer_wu(s: Socket, +sid: U32, +inc: U32) -> IO(Socket):
  send1(s, HTTP2.x_t_wu(), 0, sid, HTTP.x_be32(inc))

def peer_credit(s: Socket, +sid: U32, +inc: U32) -> IO(Socket):
  do IO<Socket>:
    s1 : Socket <- peer_wu(s, sid, inc)
    peer_wu(s1, 0, inc)

def is_ack(+typ: U32, +flags: U32) -> Bool:
  Bool.and(U32.is_eq(typ, HTTP2.x_t_settings()), U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), 1))

def peer_phase(acked: Bool, +stage: U32, +typ: U32) -> U32:
  +heads : U32 = HTTP2.x_pick(U32.is_eq(typ, HTTP2.x_t_headers()), HTTP2.x_pick(U32.is_eq(stage, STAGE_BODY()), 0, 2), 0)
  +data : U32 = HTTP2.x_pick(Bool.and(U32.is_eq(typ, HTTP2.x_t_data()), U32.is_eq(stage, STAGE_BODY())), 4, 0)
  +ack : U32 = HTTP2.x_pick(Bool.and(U32.is_eq(typ, HTTP2.x_t_settings()), acked), 3, 0)
  U32.add(heads, U32.add(data, ack))

def peer_data_phase(+total: U32) -> U32:
  HTTP2.x_pick(U32.is_ge(total, BODY()), 2, 5)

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

def c_peer_done(s: Socket, l: Listener, +stage: U32, +heads: U32, +acks: U32, +total: U32, +ok: U32) -> IO(Listener & U32):
  match stage:
    case 0:
      do IO<Listener & U32>:
        x : Unit <- TLS.tls_close(s)
        +held : U32 = b2u(U32.is_eq(heads, 0))
        +ack_bit : U32 = b2u(U32.is_eq(acks, 1))
        IO.pure(Listener & U32, (l, U32.add(held, ack_bit)))
    case 1:
      do IO<Listener & U32>:
        x : Unit <- TLS.tls_close(s)
        +served : U32 = b2u(U32.is_eq(heads, BATCH()))
        +ack_bit : U32 = b2u(U32.is_eq(acks, 1))
        IO.pure(Listener & U32, (l, U32.add(served, ack_bit)))
    case _:
      do IO<Listener & U32>:
        x : Unit <- TLS.tls_close(s)
        +whole : U32 = b2u(U32.is_eq(total, BODY()))
        +ack_bit : U32 = b2u(U32.is_eq(acks, 1))
        IO.pure(Listener & U32, (l, U32.add(ok, U32.add(whole, ack_bit))))

def s_of(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

@unsafe
def c_peer(ph: U32, +stage: U32, fuel: Nat, l: Listener, got: Socket & HTTP.Got, +buf: List<&2, U32>, +heads: U32, +acks: U32, +total: U32, +ok: U32, +sid: U32, +flen: U32) -> IO(Listener & U32):
  match ph fuel:
    case 0 0n:
      c_peer_done(s_of(got), l, stage, heads, acks, total, ok)
    case 0 _:
      do IO<Listener & U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s_of(got), buf)
        c_peer(1, stage, Nat.sub(fuel, 1n), l, got2, buf, heads, acks, total, ok, sid, flen)
    case 1 _:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          c_peer_done(s1, l, stage, heads, acks, total, ok)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid2, +flen2, +payload}:
              c_peer(peer_phase(is_ack(typ, flags), stage, typ), stage, fuel, l, (s1, HTTP.GotOk{frame, buf2}), buf2, heads, acks, total, ok, sid2, flen2)
    case 2 _:
      (s2, g2) = got
      do IO<Listener & U32>:
        s3 : Socket <- peer_answer(s2, sid)
        c_peer(0, stage, fuel, l, (s3, HTTP.GotErr{0, "next"}), buf, (heads + 1 : U32), acks, total, ok, sid, flen)
    case 3 _:
      (s4, g4) = got
      c_peer(0, stage, fuel, l, (s4, HTTP.GotErr{0, "next"}), buf, heads, (acks + 1 : U32), total, ok, sid, flen)
    case 4 _:
      (s5, g5) = got
      +ok2 : U32 = U32.and(ok, b2u(U32.is_le(flen, WIN_SMALL())))
      +total2 : U32 = U32.add(total, flen)
      c_peer(peer_data_phase(total2), stage, fuel, l, (s5, HTTP.GotErr{0, "next"}), buf, heads, acks, total2, ok2, sid, flen)
    case _ _:
      (s6, g6) = got
      do IO<Listener & U32>:
        s7 : Socket <- peer_credit(s6, sid, flen)
        c_peer(0, stage, fuel, l, (s7, HTTP.GotErr{0, "next"}), buf, heads, acks, total, ok, sid, flen)

def peer_seed(l: Listener, pre: Socket & List<&2, U32>, +stage: U32) -> IO(Listener & U32):
  (s, +acc) = pre
  c_peer(0, stage, CONC_FUEL(), l, (s, HTTP.GotErr{0, "next"}), acc, 0, 0, 0, 1, 0, 0)

def c_peer_conn(m: Listener & Result<&1, &1, U32 & String, Socket>, +stage: U32, +pay: List<&2, U32>) -> IO(Listener & U32):
  match m:
    case (l2, Fail{e}):
      IO.pure(Listener & U32, (l2, 0))
    case (l2, Done{sock}):
      do IO<Listener & U32>:
        s1 : Socket <- send1(sock, HTTP2.x_t_settings(), 0, 0, pay)
        pre : Socket & List<&2, U32> <- peer_pre(64n, (s1, Nil{}))
        peer_seed(l2, pre, stage)

def peer_sum(body: Listener & U32, +two: U32) -> IO(U32):
  (l3, +body_bits) = body
  IO.pure(U32, U32.add(two, body_bits))

def peer_body(l: Listener, +two: U32) -> IO(U32):
  do IO<U32>:
    m3 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    body : Listener & U32 <- c_peer_conn(m3, STAGE_BODY(), win_pay(WIN_SMALL()))
    peer_sum(body, two)

def peer_high(l: Listener & U32, +one: U32) -> IO(U32):
  (l2, +two) = l
  peer_body(l2, U32.add(one, two))

def peer_next(low: Listener & U32) -> IO(U32):
  (l1, +one) = low
  do IO<U32>:
    m2 : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l1, CERT(), KEY())
    high : Listener & U32 <- c_peer_conn(m2, STAGE_HIGH(), cap_pay(CAP_HIGH()))
    peer_high(high, one)

def c_peer_start(l: Listener) -> IO(U32):
  do IO<U32>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    low : Listener & U32 <- c_peer_conn(m, STAGE_LOW(), cap_pay(CAP_LOW()))
    peer_next(low)

def c_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(U32) <- IO.fork(U32, cli_go(port))
    +peer_bits : U32 <- c_peer_start(l)
    +cli_bits : U32 <- IO.join(U32, chan)
    IO.pure(U32, U32.add(pure_score(), U32.add(peer_bits, cli_bits)))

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
    b1 : Listener & U32 <- listen_any(32n, PORT())
    +s1 : U32 <- run(b1)
    b2 : Listener & U32 <- listen_any(32n, CONC_PORT())
    +s2 : U32 <- c_run(b2)
    +total : U32 = (s1 + s2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|19
