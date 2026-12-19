# settings.bend: cinco cenários SETTINGS em um arquivo.
# Frases curtas. Cada cenário roda em sequência. A soma dá o total.
# ack: bomba responde SETTINGS no meio do envio. Quatro cheques. Vale 15.
# mid: SETTINGS no meio do envio muda a janela inicial. Três cheques. Vale 3.
# size: carga de SETTINGS fora de múltiplo de seis. Fio mais puro. Vale 5.
# win: envio usa a janela do par. Fio mais puro. Vale 9.
# debt: SETTINGS baixa a janela e cria dívida. Dois lados. Vale 6.
# Ouro 38 = 15 + 3 + 5 + 9 + 6. Nomes com prefixo. Nenhum def se repete.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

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

# --- cenário ack ---
def ack_PORT() -> U32:
  18856


def ack_HOST() -> String:
  "127.0.0.1"


def ack_CERT() -> String:
  "tests/io/tls_test_cert.pem"


def ack_KEY() -> String:
  "tests/io/tls_test_key.pem"

# The first stream window, and the body the handler answers. The body is
# larger than the window, so the send parks after the first frame.

def ack_WIN1() -> U32:
  1024


def ack_BODY() -> U32:
  4096

# The window the peer grants behind the mid-send SETTINGS: negative WIN1
# plus this grant is exactly the rest of the body.

def ack_GRANT() -> U32:
  4096


def ack_FUEL() -> Nat:
  64n

# Score bits, one per check.

def ack_ACC_ACK_FIRST() -> U32:
  1


def ack_ACC_ACK_TWO() -> U32:
  2


def ack_ACC_BODY() -> U32:
  4


def ack_ACC_END() -> U32:
  8


def ack_b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# Sets one score bit when the check passes.

def ack_set_bit(is_ok: Bool, +bit: U32, +acc: U32) -> U32:
  match is_ok:
    case True{}:
      U32.or(acc, bit)
    case False{}:
      acc


def ack_sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s


def ack_is_end(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream())


def ack_is_ack(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), HTTP2.x_f_ack())


def ack_set_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v))


def ack_fill_go(+n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      ack_fill_go(p, b, b <> acc)


def ack_srv_body() -> List<&2, U32>:
  ack_fill_go(U32.to_nat(ack_BODY()), 120, Nil{})


def ack_srv(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, ack_srv_body()})


def ack_req_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":method", "GET"}, HTTP.Hdr{":path", "/body"}, HTTP.Hdr{":scheme", "https"}])


def ack_send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, ack_sock_of(w))


def ack_send_pref(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, HTTP2.x_preface())
    IO.pure(Socket, ack_sock_of(w))

# The peer answers a fresh SETTINGS of the server and ignores an ACK.

def ack_go(s: Socket, is_fresh: Bool) -> IO(Socket):
  match is_fresh:
    case True{}:
      ack_send1(s, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})
    case False{}:
      IO.pure(Socket, s)


def ack_settings(s: Socket, +flags: U32) -> IO(Socket):
  ack_go(s, Bool.not(ack_is_ack(flags)))

# The first frame after the mid-send SETTINGS: 1 when it is the ACK, 2
# when it is not, 0 while the mid-send SETTINGS is still to come.

def ack_first_go(+ack: Bool, +first: U32) -> U32:
  match ack first:
    case True{} 0:
      1
    case False{} 0:
      2
    case _ _:
      first


def ack_first_step(+ack: Bool, +mid: U32, +first: U32) -> U32:
  match mid:
    case 1:
      ack_first_go(ack, first)
    case _:
      first


def ack_acks_add(ack: Bool, +acks: U32) -> U32:
  U32.add(acks, ack_b2u(ack))

# A DATA frame of stream 1 adds its payload to the stream total.

def ack_total1(+t1: U32, +sid: U32, +pay: List<&2, U32>) -> U32:
  match sid:
    case 1:
      (t1 + HTTP.x_len32(pay) : U32)
    case _:
      t1


def ack_done1_go(+done1: U32, +sid: U32, +flags: U32) -> U32:
  match sid:
    case 1:
      U32.max(done1, ack_b2u(ack_is_end(flags)))
    case _:
      done1

# The SETTINGS of the mid-send window and the grant behind it: the window
# of stream 1 turns negative, and the grant brings it back to the rest of
# the body. Both frames leave after the first DATA frame of the body,
# because that frame spends the whole first window.

def ack_mid_go(s: Socket, is_mid: Bool) -> IO(Socket):
  match is_mid:
    case True{}:
      do IO<Socket>:
        s1 : Socket <- ack_send1(s, HTTP2.x_t_settings(), 0, 0, ack_set_pay(0))
        ack_send1(s1, HTTP2.x_t_wu(), 0, 1, HTTP.x_be32(ack_GRANT()))
    case False{}:
      IO.pure(Socket, s)

# Closes the connection and answers the score. The ACK count is read here,
# so the second bit proves exactly two ACKs before the body ends.

def ack_peer_stop(s: Socket, +acks: U32, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    IO.pure(U32, ack_set_bit(U32.is_eq(acks, 2), ack_ACC_ACK_TWO(), acc))

# The peer loop: phase 0 reads, phase 1 dispatches. The state is the body
# total, the ACK count, the mid-send flag, the first-frame answer, the
# END_STREAM flag and the score.

@unsafe
def ack_peer_loop(ph: U32, fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +t1: U32, +acks: U32, +mid: U32, +first: U32, +done1: U32, +acc: U32) -> IO(U32):
  match ph:
    case 0:
      match fuel:
        case 0n:
          (s0, g0) = got
          ack_peer_stop(s0, acks, acc)
        case 1n+f:
          (s1, g1) = got
          do IO<U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s1, buf)
            ack_peer_disp(f, got2, buf, t1, acks, mid, first, done1, acc)
    case _:
      (s9, g9) = got
      ack_peer_stop(s9, acks, acc)


@unsafe
def ack_peer_disp(fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +t1: U32, +acks: U32, +mid: U32, +first: U32, +done1: U32, +acc: U32) -> IO(U32):
  (s, g) = got
  match g:
    case HTTP.GotErr{code, msg}:
      ack_peer_stop(s, acks, acc)
    case HTTP.GotOk{+frame, +buf2}:
      match frame:
        case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
          match typ:
            case 4:
              +ack : Bool = ack_is_ack(flags)
              do IO<U32>:
                s2 : Socket <- ack_settings(s, flags)
                +acks2 : U32 = ack_acks_add(ack, acks)
                +first2 : U32 = ack_first_step(ack, mid, first)
                +acc2 : U32 = ack_set_bit(Bool.and(U32.is_eq(mid, 1), Bool.and(U32.is_eq(first, 0), ack)), ack_ACC_ACK_FIRST(), acc)
                ack_peer_loop(0, fuel, (s2, HTTP.GotErr{0, "next"}), buf2, t1, acks2, mid, first2, done1, acc2)
            case 0:
              do IO<U32>:
                +t1b : U32 = ack_total1(t1, sid, payload)
                +go_mid : Bool = Bool.and(U32.is_eq(mid, 0), U32.is_ge(t1b, ack_WIN1()))
                s2 : Socket <- ack_mid_go(s, go_mid)
                +mid2 : U32 = U32.max(mid, ack_b2u(go_mid))
                +first2 : U32 = ack_first_step(False{}, mid, first)
                +d1 : U32 = ack_done1_go(done1, sid, flags)
                +acc2 : U32 = ack_set_bit(U32.is_eq(t1b, ack_BODY()), ack_ACC_BODY(), acc)
                +acc3 : U32 = ack_set_bit(Bool.and(U32.is_eq(d1, 1), U32.is_eq(t1b, ack_BODY())), ack_ACC_END(), acc2)
                ack_peer_after(s2, U32.is_eq(d1, 1), acc3, fuel, buf2, t1b, acks, mid2, first2, d1)
            case _:
              +first2 : U32 = ack_first_step(False{}, mid, first)
              ack_peer_loop(0, fuel, (s, HTTP.GotErr{0, "next"}), buf2, t1, acks, mid, first2, done1, acc)

# The end of the body closes the run.

@unsafe
def ack_peer_after(s: Socket, is_done: Bool, +acc: U32, fuel: Nat, +buf: List<&2, U32>, +t1: U32, +acks: U32, +mid: U32, +first: U32, +done1: U32) -> IO(U32):
  match is_done:
    case True{}:
      ack_peer_stop(s, acks, acc)
    case False{}:
      ack_peer_loop(0, fuel, (s, HTTP.GotErr{0, "next"}), buf, t1, acks, mid, first, done1, acc)

# The handshake: preface, a SETTINGS with WIN1, the connection credit and
# the request of stream 1.

def ack_peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- ack_send_pref(sock)
    s2 : Socket <- ack_send1(s1, HTTP2.x_t_settings(), 0, 0, ack_set_pay(ack_WIN1()))
    s3 : Socket <- ack_send1(s2, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(65535))
    s4 : Socket <- ack_send1(s3, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, ack_req_block())
    ack_peer_loop(0, ack_FUEL(), (s4, HTTP.GotErr{0, "next"}), Nil{}, 0, 0, 0, 0, 0, 0)


def ack_peer_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      ack_peer_go(sock)


def ack_peer(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(ack_HOST(), port)
    ack_peer_conn(conn)


def ack_server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~ack_srv, l, ack_CERT(), ack_KEY())
    IO.pure(Unit, Unit{})


def ack_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, ack_server_side(l))
    +score : U32 <- ack_peer(port)
    return score


# --- cenário mid ---
def mid_PORT() -> U32:
  18852


def mid_HOST() -> String:
  "127.0.0.1"


def mid_CERT() -> String:
  "tests/io/tls_test_cert.pem"


def mid_KEY() -> String:
  "tests/io/tls_test_key.pem"

# The announced initial window of the first and the second SETTINGS, and
# the body the handler answers.

def mid_WIN1() -> U32:
  1024


def mid_WIN2() -> U32:
  4096


def mid_BODY() -> U32:
  4096


def mid_FUEL() -> Nat:
  48n


def mid_b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0


def mid_weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0


def mid_sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s


def mid_is_end(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream())


def mid_set_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v))


def mid_fill_go(+n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      mid_fill_go(p, b, b <> acc)


def mid_srv_body() -> List<&2, U32>:
  mid_fill_go(U32.to_nat(mid_BODY()), 120, Nil{})


def mid_srv(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, mid_srv_body()})


def mid_req_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":method", "GET"}, HTTP.Hdr{":path", "/body"}, HTTP.Hdr{":scheme", "https"}])


def mid_send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, mid_sock_of(w))


def mid_send_pref(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, HTTP2.x_preface())
    IO.pure(Socket, mid_sock_of(w))

# The score of one stream: the whole body, and the first DATA frame of
# stream 3 at the second window.

def mid_bits(+acc: U32, +t1: U32, +first3: U32, +t3: U32, done1: Bool, done3: Bool) -> U32:
  +b1 : U32 = mid_weigh(Bool.and(done1, U32.is_eq(t1, mid_BODY())), 1)
  +f3 : U32 = mid_weigh(U32.is_eq(first3, mid_WIN2()), 2)
  +b3 : U32 = mid_weigh(Bool.and(done3, U32.is_eq(t3, mid_BODY())), 4)
  U32.or(acc, U32.or(b1, U32.or(f3, b3)))


def mid_popcount(+acc: U32) -> U32:
  U32.add(U32.and(acc, 1), U32.add(U32.and(U32.shrn(acc, 1n), 1), U32.add(U32.and(U32.shrn(acc, 2n), 1), U32.and(U32.shrn(acc, 3n), 1))))


def mid_peer_stop(s: Socket, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    IO.pure(U32, mid_popcount(acc))

# The peer loop: phase 0 reads, phase 1 dispatches, phase 2 handles DATA.
# The state is the byte totals, the first frame of stream 3, the second
# SETTINGS flag and the finished flags of the two streams.

@unsafe
def mid_peer_loop(ph: U32, fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +t1: U32, +t3: U32, +first3: U32, +sent2: U32, +sent3: U32, +done1: U32, +done3: U32, +acc: U32) -> IO(U32):
  match ph:
    case 0:
      match fuel:
        case 0n:
          (s0, g0) = got
          mid_peer_stop(s0, acc)
        case 1n+f:
          (s1, g1) = got
          do IO<U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s1, buf)
            mid_peer_disp(f, got2, buf, t1, t3, first3, sent2, sent3, done1, done3, acc)
    case _:
      (s9, g9) = got
      mid_peer_stop(s9, acc)

# The frames the peer reads: SETTINGS is acked, DATA is counted, and the
# request of stream 3 leaves after the answer of stream 1.

@unsafe
def mid_peer_disp(fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +t1: U32, +t3: U32, +first3: U32, +sent2: U32, +sent3: U32, +done1: U32, +done3: U32, +acc: U32) -> IO(U32):
  (s, g) = got
  match g:
    case HTTP.GotErr{code, msg}:
      mid_peer_stop(s, acc)
    case HTTP.GotOk{+frame, +buf2}:
      match frame:
        case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
          match typ:
            case 4:
              do IO<U32>:
                s2 : Socket <- mid_ack_settings(s, flags)
                mid_peer_loop(0, fuel, (s2, HTTP.GotErr{0, "next"}), buf2, t1, t3, first3, sent2, sent3, done1, done3, acc)
            case 0:
              do IO<U32>:
                s2 : Socket <- mid_data_go(s, sid, flags, payload, t1, t3, first3, sent2)
                +t1b : U32 = mid_total1(sid, t1, payload)
                +t3b : U32 = mid_total3(sid, t3, payload)
                +f3 : U32 = mid_first3_of(sid, first3, payload)
                +sd : U32 = mid_sent2_go(sid, t1b, sent2)
                +s3 : U32 = mid_sent3_go(sid, t3b, sent3)
                +d1 : U32 = mid_done1_go(sid, done1, flags)
                +d3 : U32 = mid_done3_go(sid, done3, flags)
                +acc2 : U32 = mid_bits(acc, t1b, f3, t3b, U32.is_eq(d1, 1), U32.is_eq(d3, 1))
                mid_peer_after(s2, U32.is_eq(d3, 1), acc2, fuel, buf2, t1b, t3b, f3, sd, s3, d1, d3)
            case _:
              mid_peer_loop(0, fuel, (s, HTTP.GotErr{0, "next"}), buf2, t1, t3, first3, sent2, sent3, done1, done3, acc)

# The end of the batch: the second stream closes the cell.

@unsafe
def mid_peer_after(s: Socket, is_done: Bool, +acc: U32, fuel: Nat, +buf: List<&2, U32>, +t1: U32, +t3: U32, +first3: U32, +sent2: U32, +sent3: U32, +done1: U32, +done3: U32) -> IO(U32):
  match is_done:
    case True{}:
      mid_peer_stop(s, acc)
    case False{}:
      mid_peer_loop(0, fuel, (s, HTTP.GotErr{0, "next"}), buf, t1, t3, first3, sent2, sent3, done1, done3, acc)


def mid_ack_go(s: Socket, is_fresh: Bool) -> IO(Socket):
  match is_fresh:
    case True{}:
      mid_send1(s, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})
    case False{}:
      IO.pure(Socket, s)


def mid_ack_settings(s: Socket, +flags: U32) -> IO(Socket):
  mid_ack_go(s, U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), 0))


def mid_total1(+sid: U32, +t1: U32, +pay: List<&2, U32>) -> U32:
  match sid:
    case 1:
      (t1 + HTTP.x_len32(pay) : U32)
    case _:
      t1


def mid_total3(+sid: U32, +t3: U32, +pay: List<&2, U32>) -> U32:
  match sid:
    case 3:
      (t3 + HTTP.x_len32(pay) : U32)
    case _:
      t3


def mid_first3_step(is_zero: Bool, +first3: U32, +pay: List<&2, U32>) -> U32:
  match is_zero:
    case True{}:
      HTTP.x_len32(pay)
    case False{}:
      first3


def mid_first3_of(+sid: U32, +first3: U32, +pay: List<&2, U32>) -> U32:
  match sid:
    case 3:
      mid_first3_step(U32.is_eq(first3, 0), first3, pay)
    case _:
      first3


def mid_sent2_step(is_full: Bool, +sent2: U32) -> U32:
  match is_full:
    case True{}:
      1
    case False{}:
      sent2


def mid_sent2_go(+sid: U32, +t1: U32, +sent2: U32) -> U32:
  match sid:
    case 1:
      mid_sent2_step(U32.is_ge(t1, mid_WIN1()), sent2)
    case _:
      sent2


def mid_sent3_step(is_full: Bool, +sent3: U32) -> U32:
  match is_full:
    case True{}:
      1
    case False{}:
      sent3


def mid_sent3_go(+sid: U32, +t3: U32, +sent3: U32) -> U32:
  match sid:
    case 3:
      mid_sent3_step(U32.is_ge(t3, mid_WIN1()), sent3)
    case _:
      sent3


def mid_done_step(fin: Bool, +done: U32) -> U32:
  match fin:
    case True{}:
      1
    case False{}:
      done


def mid_done1_go(+sid: U32, +done1: U32, +flags: U32) -> U32:
  match sid:
    case 1:
      mid_done_step(mid_is_end(flags), done1)
    case _:
      done1


def mid_done3_go(+sid: U32, +done3: U32, +flags: U32) -> U32:
  match sid:
    case 3:
      mid_done_step(mid_is_end(flags), done3)
    case _:
      done3

# The side effects of one DATA frame: the second SETTINGS leaves after the
# peer has WIN1 bytes of stream 1, and the request of stream 3 leaves after
# the answer of stream 1 ends.
# The stream-3 credit: the peer grants the second window after WIN1 bytes,
# so a send that keeps WIN1 finishes in WIN1-byte frames and the cell
# answers a number instead of a timeout.

def mid_data3_go(s: Socket, is_full: Bool) -> IO(Socket):
  match is_full:
    case True{}:
      mid_send1(s, HTTP2.x_t_wu(), 0, 3, HTTP.x_be32(mid_WIN2()))
    case False{}:
      IO.pure(Socket, s)


def mid_data1_go(s: Socket, is_send2: Bool, fin: Bool) -> IO(Socket):
  match is_send2:
    case True{}:
      mid_send1(s, HTTP2.x_t_settings(), 0, 0, mid_set_pay(mid_WIN2()))
    case False{}:
      match fin:
        case True{}:
          mid_send1(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 3, mid_req_block())
        case False{}:
          IO.pure(Socket, s)


def mid_data_go(s: Socket, +sid: U32, +flags: U32, +pay: List<&2, U32>, +t1: U32, +t3: U32, +first3: U32, +sent2: U32) -> IO(Socket):
  match sid:
    case 3:
      mid_data3_go(s, U32.is_ge((t3 + HTTP.x_len32(pay) : U32), mid_WIN1()))
    case 1:
      +next1 : U32 = (t1 + HTTP.x_len32(pay) : U32)
      mid_data1_go(s, Bool.and(U32.is_ge(next1, mid_WIN1()), U32.is_eq(sent2, 0)), mid_is_end(flags))
    case _:
      IO.pure(Socket, s)

# The handshake: preface, a SETTINGS with WIN1, the connection credit and
# the request of stream 1.

def mid_peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- mid_send_pref(sock)
    s2 : Socket <- mid_send1(s1, HTTP2.x_t_settings(), 0, 0, mid_set_pay(mid_WIN1()))
    s3 : Socket <- mid_send1(s2, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(65535))
    s4 : Socket <- mid_send1(s3, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, mid_req_block())
    mid_peer_loop(0, mid_FUEL(), (s4, HTTP.GotErr{0, "next"}), Nil{}, 0, 0, 0, 0, 0, 0, 0, 0)


def mid_peer_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      mid_peer_go(sock)


def mid_peer(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(mid_HOST(), port)
    mid_peer_conn(conn)


def mid_server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~mid_srv, l, mid_CERT(), mid_KEY())
    IO.pure(Unit, Unit{})


def mid_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, mid_server_side(l))
    +score : U32 <- mid_peer(port)
    return score


# --- cenário size ---
def size_PORT() -> U32:
  18850


def size_HOST() -> String:
  "127.0.0.1"


def size_CERT() -> String:
  "tests/io/tls_test_cert.pem"


def size_KEY() -> String:
  "tests/io/tls_test_key.pem"


def size_FRAME_SIZE() -> U32:
  6


def size_FUEL() -> Nat:
  16n


def size_b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0


def size_score_ok(is_ok: Bool) -> U32:
  size_b2u(is_ok)

# A SETTINGS payload of seven octets: one valid entry and one stray byte.

def size_bad_pay() -> List<&2, U32>:
  [0, 4, 0, 0, 0, 255, 0]


def size_srv(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, Nil{}})


def size_sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s


def size_send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, size_sock_of(w))


def size_send_pref(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, HTTP2.x_preface())
    IO.pure(Socket, size_sock_of(w))

# The peer reads until GOAWAY. The code is the second word of the payload.

@unsafe
def size_peer_loop(fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +acc: U32) -> IO(U32):
  match fuel:
    case 0n:
      (s0, g0) = got
      do IO<U32>:
        x : Unit <- TLS.tls_close(s0)
        IO.pure(U32, acc)
    case 1n+f:
      (s1, g1) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s1, buf)
        size_peer_frame(f, got2, buf, acc)


def size_peer_frame(fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +acc: U32) -> IO(U32):
  (s, g) = got
  match g:
    case HTTP.GotErr{code, msg}:
      do IO<U32>:
        x : Unit <- TLS.tls_close(s)
        IO.pure(U32, acc)
    case HTTP.GotOk{+frame, +buf2}:
      match frame:
        case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
          match typ:
            case 7:
              +code : U32 = HTTP2.x_be32_rd(HTTP.x_drop32(4, payload))
              do IO<U32>:
                x : Unit <- TLS.tls_close(s)
                IO.pure(U32, U32.add(acc, size_score_ok(U32.is_eq(code, size_FRAME_SIZE()))))
            case _:
              size_peer_loop(fuel, (s, HTTP.GotErr{0, "next"}), buf2, acc)


@unsafe
def size_peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- size_send_pref(sock)
    s2 : Socket <- size_send1(s1, HTTP2.x_t_settings(), 0, 0, size_bad_pay())
    size_peer_loop(size_FUEL(), (s2, HTTP.GotErr{0, "next"}), Nil{}, 0)


def size_peer_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      size_peer_go(sock)


def size_peer(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(size_HOST(), port)
    size_peer_conn(conn)


def size_server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~size_srv, l, size_CERT(), size_KEY())
    IO.pure(Unit, Unit{})


def size_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, size_server_side(l))
    +wire : U32 <- size_peer(port)
    +pure : U32 = U32.add(size_score_ok(HTTP2.x_frame.size_ok(4, 6)), U32.add(size_score_ok(Bool.not(HTTP2.x_frame.size_ok(4, 7))), U32.add(size_score_ok(HTTP2.x_frame.size_ok(4, 12)), size_score_ok(Bool.not(HTTP2.x_frame.size_ok(6, 7))))))
    +score : U32 = U32.add(wire, pure)
    return score


# --- cenário win ---
def win_PORT() -> U32:
  18798


def win_HOST() -> String:
  "127.0.0.1"


def win_CERT() -> String:
  "tests/io/tls_test_cert.pem"


def win_KEY() -> String:
  "tests/io/tls_test_key.pem"

# The stream window the peer announces, and the body it requests.

def win_WIN() -> U32:
  1024


def win_BODY() -> U32:
  4096

# Frames the peer reads before it stops: one DATA frame per window, plus
# the SETTINGS, the empty END_STREAM frame and a reserve.

def win_FUEL() -> Nat:
  32n

# Acc bits, one per wire check.

def win_ACC_LIMIT() -> U32:
  1


def win_ACC_ORDER() -> U32:
  2


def win_ACC_TOTAL() -> U32:
  4


def win_ACC_END() -> U32:
  8


def win_b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0


def win_weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0


def win_bit_ok(+acc: U32, +bit: U32) -> Bool:
  U32.is_eq(U32.and(acc, bit), bit)

# --- pure: the shift rule of a second SETTINGS ------------------------

# A SETTINGS payload that announces INITIAL_WINDOW_SIZE only.

def win_set_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v))

# Checks the new base, the new window and the room it gives of one
# SETTINGS step.

def win_pair_ok(p: U32 & U32, +want_base: U32, +want_sw: U32, +want_room: U32) -> U32:
  match p:
    case (b, +w):
      U32.mul(U32.mul(win_b2u(U32.is_eq(b, want_base)), win_b2u(U32.is_eq(w, want_sw))), win_b2u(U32.is_eq(HTTP2.x_win_room(w), want_room)))


def win_shift_ok(+pay: List<&2, U32>, +sw: U32, +cur: U32, +want_base: U32, +want_sw: U32, +want_room: U32) -> U32:
  win_pair_ok(HTTP2.x_settings.iw_step(pay, sw, cur), want_base, want_sw, want_room)

# Grow from 1024 to 4096, shrink from 4096 to 1024, a shrink past the
# window, the same value, and a payload without the setting.

def win_pure_score() -> U32:
  +grow : U32 = win_shift_ok(win_set_pay(4096), 1000, 1024, 4096, 4072, 4072)
  +shrink : U32 = win_shift_ok(win_set_pay(1024), 5000, 4096, 1024, 1928, 1928)
  +cut : U32 = win_shift_ok(win_set_pay(1024), 100, 4096, 1024, U32.sub(0, 2972), 0)
  +same : U32 = win_shift_ok(win_set_pay(1024), 777, 1024, 1024, 777, 777)
  +none : U32 = win_shift_ok(Nil{}, 777, 1024, 1024, 777, 777)
  U32.add(grow, U32.add(shrink, U32.add(cut, U32.add(same, none))))

# --- live: the raw peer ------------------------------------------------


def win_sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s


def win_is_end(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream())

# The phase of a DATA frame: 3 closes the stream, 4 credits the window.

def win_data_ph(done: Bool) -> U32:
  match done:
    case True{}:
      3
    case False{}:
      4

# The body holds byte j mod 256 at index j. A lost or moved byte then
# changes the order check.

@unsafe
def win_body_go(+n: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0:
      acc
    case _:
      win_body_go((n - 1 : U32), U32.and((n - 1 : U32), 255) <> acc)


def win_srv_body() -> List<&2, U32>:
  win_body_go(win_BODY(), Nil{})

# The payload bytes at the running index: byte j holds j mod 256.

def win_bytes_go(+pay: List<&2, U32>, +i: U32) -> Bool:
  match pay:
    case Nil{}:
      True{}
    case +h <> t:
      Bool.and(U32.is_eq(h, U32.and(i, 255)), win_bytes_go(t, (i + 1 : U32)))


def win_bytes_ok(+pay: List<&2, U32>, +i: U32) -> Bool:
  win_bytes_go(pay, i)


def win_srv(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{+method, +path, +headers, +body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, win_srv_body()})

# The request block: a head needs :method and :path (RFC 9113 8.3.1).

def win_req_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":method", "GET"}, HTTP.Hdr{":scheme", "https"}, HTTP.Hdr{":path", "/body"}])

# Writes one frame and answers the socket.

def win_send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, win_sock_of(w))

# Writes the preface, which is not a frame.

def win_send_pref(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, HTTP2.x_preface())
    IO.pure(Socket, win_sock_of(w))

# Credits one consumed DATA frame on the stream and on the connection.

def win_credit(s: Socket, +len: U32) -> IO(Socket):
  do IO<Socket>:
    s1 : Socket <- win_send1(s, HTTP2.x_t_wu(), 0, 1, HTTP.x_be32(len))
    win_send1(s1, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(len))

# The bits one DATA frame proves. Only a frame with bytes proves the limit
# and the order. The empty END_STREAM frame closes the stream.

def win_data_bits(+acc: U32, +pay: List<&2, U32>, +total: U32) -> U32:
  +len : U32 = HTTP.x_len32(pay)
  +has : Bool = U32.is_gt(len, 0)
  +limit_ok : Bool = Bool.and(has, U32.is_le(len, win_WIN()))
  +order_ok : Bool = Bool.and(has, win_bytes_ok(pay, total))
  U32.or(acc, U32.or(win_weigh(limit_ok, win_ACC_LIMIT()), win_weigh(order_ok, win_ACC_ORDER())))

# The close that answers the wire score, four bits at most.

def win_wire_bits(+acc: U32, +total: U32) -> U32:
  +t : U32 = win_weigh(U32.is_eq(total, win_BODY()), win_ACC_TOTAL())
  U32.or(acc, t)


def win_wire_score(+all: U32) -> U32:
  U32.add(win_b2u(win_bit_ok(all, win_ACC_LIMIT())), U32.add(win_b2u(win_bit_ok(all, win_ACC_ORDER())), U32.add(win_b2u(win_bit_ok(all, win_ACC_TOTAL())), win_b2u(win_bit_ok(all, win_ACC_END())))))


def win_peer_stop(s: Socket, +acc: U32, +total: U32, done: Bool) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +fin : U32 = win_weigh(done, win_ACC_END())
    +all : U32 = win_wire_bits(U32.or(acc, fin), total)
    IO.pure(U32, win_wire_score(all))

# The peer loop: phase 0 reads one frame, phase 1 dispatches it, phase 2
# reads a DATA frame, phase 3 closes the stream and phase 4 credits the
# window. One def holds the chain because Bend rejects mutual recursion.
# @unsafe: the phase ping-pong does not shrink a structural argument; FUEL
# bounds the loop.

@unsafe
def win_peer_loop(ph: U32, fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, acc: U32, +typ: U32, +flags: U32, +pay: List<&2, U32>) -> IO(U32):
  match ph:
    case 0:
      match fuel:
        case 0n:
          (s0, g0) = got
          win_peer_stop(s0, acc, total, False{})
        case 1n+f:
          (s0, g0) = got
          do IO<U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
            win_peer_loop(1, f, got2, buf, total, acc, 0, 0, Nil{})
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          win_peer_stop(s1, acc, total, False{})
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid, +flen, +payload}:
              win_peer_loop(2, fuel, (s1, HTTP.GotErr{0, "next"}), buf2, total, acc, typ2, flags2, payload)
    case 2:
      match typ:
        case 0:
          +len : U32 = HTTP.x_len32(pay)
          +t2 : U32 = (total + len : U32)
          +acc2 : U32 = win_data_bits(acc, pay, total)
          win_peer_loop(win_data_ph(win_is_end(flags)), fuel, got, buf, t2, acc2, 0, flags, pay)
        case _:
          win_peer_loop(0, fuel, got, buf, total, acc, 0, 0, Nil{})
    case 3:
      (s3, g3) = got
      win_peer_stop(s3, acc, total, True{})
    case 4:
      (s4, g4) = got
      do IO<U32>:
        s5 : Socket <- win_credit(s4, HTTP.x_len32(pay))
        win_peer_loop(0, fuel, (s5, HTTP.GotErr{0, "next"}), buf, total, acc, 0, 0, Nil{})
    case _:
      (s9, g9) = got
      win_peer_stop(s9, acc, total, False{})

# The handshake order: preface, a SETTINGS with the announced window, then
# one request. The loop reads the SETTINGS before the HEADERS.

def win_peer_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        s1 : Socket <- win_send_pref(sock)
        s2 : Socket <- win_send1(s1, HTTP2.x_t_settings(), 0, 0, win_set_pay(win_WIN()))
        s3 : Socket <- win_send1(s2, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, win_req_block())
        win_peer_loop(0, win_FUEL(), (s3, HTTP.GotErr{0, "next"}), Nil{}, 0, 0, 0, 0, Nil{})


def win_peer_go(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(win_HOST(), port)
    win_peer_conn(conn)


def win_server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~win_srv, l, win_CERT(), win_KEY())
    IO.pure(Unit, Unit{})

# The fork is left running: the process exits after the score.

def win_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, win_server_side(l))
    +wire : U32 <- win_peer_go(port)
    +score : U32 = U32.add(wire, win_pure_score())
    return score


# --- cenário debt ---
def debt_PORT() -> U32:
  18941


def debt_HOST() -> String:
  "127.0.0.1"


def debt_CERT() -> String:
  "tests/io/tls_test_cert.pem"


def debt_KEY() -> String:
  "tests/io/tls_test_key.pem"

# The window both peers start with, the value the mid-send SETTINGS
# announces, the body of each scenario and the credit that pays the debt.

def debt_WIN0() -> U32:
  65535


def debt_WIN1() -> U32:
  1024


def debt_BODY() -> U32:
  200000


def debt_GRANT() -> U32:
  65535

# The client preface is 24 bytes of magic and is not a frame.

def debt_PREFACE_LEN() -> U32:
  24

# Frames the peer reads before it stops: the SETTINGS exchange, the frames
# of the body and a reserve.

def debt_FUEL() -> Nat:
  512n

# The stage of the peer: 0 before the trigger, 1 while it measures the
# burst the new window allows, and 2 after the grant that pays the rest.

def debt_STAGE_PRE() -> U32:
  0


def debt_STAGE_POST() -> U32:
  1


def debt_STAGE_GRANT() -> U32:
  2

# The verdict of the burst: 1 when the window bounds it, 2 when it
# overruns the window.

def debt_BOUND_OK() -> U32:
  1


def debt_BOUND_BAD() -> U32:
  2


def debt_b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0


def debt_x_bound(ok: Bool) -> U32:
  match ok:
    case True{}:
      debt_BOUND_OK()
    case False{}:
      debt_BOUND_BAD()


def debt_bound_of(+n: U32) -> U32:
  debt_x_bound(Bool.and(U32.is_gt(n, 0), U32.is_le(n, debt_WIN1())))

# True from the frame that spends the first window on.

def debt_is_spent(+total: U32) -> Bool:
  U32.is_ge(total, debt_WIN0())

# Bytes of one body. The peer counts them and never reads a value.

def debt_body_go(fuel: Nat, acc: List<&2, U32>) -> List<&2, U32>:
  match fuel:
    case 0n:
      acc
    case 1n+f:
      debt_body_go(f, 97 <> acc)


def debt_body() -> List<&2, U32>:
  debt_body_go(U32.to_nat(debt_BODY()), Nil{})

# A PING payload. The answer echoes it, so the peer reads it back.

def debt_PING_PAY() -> List<&2, U32>:
  List.append(&2, U32, HTTP.x_be32(20261104), HTTP.x_be32(0))

# --- the raw peer, shared by both scenarios ---------------------------


def debt_sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

# Writes one frame and answers the socket.

def debt_send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, debt_sock_of(w))

# A SETTINGS payload with INITIAL_WINDOW_SIZE only.

def debt_set_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v))

# The two WINDOW_UPDATE frames of one grant: the stream and the connection.

def debt_peer_grant(s: Socket) -> IO(Socket):
  do IO<Socket>:
    s1 : Socket <- debt_send1(s, HTTP2.x_t_wu(), 0, 1, HTTP.x_be32(debt_GRANT()))
    debt_send1(s1, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(debt_GRANT()))

# The mid-send lowering, the grant that pays the debt it leaves, and the
# PING whose answer marks the end of the burst.

def debt_peer_trigger(s: Socket) -> IO(Socket):
  do IO<Socket>:
    s1 : Socket <- debt_send1(s, HTTP2.x_t_settings(), 0, 0, debt_set_pay(debt_WIN1()))
    s2 : Socket <- debt_peer_grant(s1)
    debt_send1(s2, HTTP2.x_t_ping(), 0, 0, debt_PING_PAY())


def debt_peer_answer(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, HTTP2.x_block([HTTP.Hdr{":status", "200"}]))
    IO.pure(Socket, debt_sock_of(w))

# The answer the raw server owes the client. The raw client owes none.

def debt_peer_close(is_server: Bool, s: Socket) -> IO(Socket):
  match is_server:
    case True{}:
      debt_peer_answer(s)
    case False{}:
      IO.pure(Socket, s)


def debt_peer_ack(s: Socket) -> IO(Socket):
  debt_send1(s, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})

# The action of one frame: 1 acknowledges a fresh SETTINGS, 2 counts a
# DATA frame, 3 closes the burst on our PING answer and 0 ignores the
# frame.

def debt_peer_act_set(fresh: Bool) -> U32:
  match fresh:
    case True{}:
      1
    case False{}:
      0


def debt_is_ack_flag(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), 1)


def debt_peer_act_ping(is_ack: Bool) -> U32:
  match is_ack:
    case True{}:
      3
    case False{}:
      0


def debt_peer_act(+typ: U32, +flags: U32) -> U32:
  match typ:
    case 4:
      debt_peer_act_set(U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), 0))
    case 0:
      2
    case 6:
      debt_peer_act_ping(debt_is_ack_flag(flags))
    case _:
      0


def debt_end_flag(+flags: U32) -> U32:
  U32.and(flags, HTTP2.x_f_end_stream())

# The close: three checks, one line each, and the count.

def debt_peer_bit(name: String, +bit: U32) -> IO(Unit):
  IO.print(String.append(name, String.append(" ", U32.show(bit))))


def debt_peer_finish(+tag: String, s: Socket, +total: U32, +bounded: U32, +ends: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +bounded_bit : U32 = debt_b2u(U32.is_eq(bounded, debt_BOUND_OK()))
    +body_bit : U32 = debt_b2u(U32.is_eq(total, debt_BODY()))
    +end_bit : U32 = debt_b2u(U32.is_eq(ends, 1))
    p1 : Unit <- debt_peer_bit(String.append(tag, ".bounded"), bounded_bit)
    p2 : Unit <- debt_peer_bit(String.append(tag, ".body"), body_bit)
    p3 : Unit <- debt_peer_bit(String.append(tag, ".end"), end_bit)
    IO.pure(U32, U32.add(bounded_bit, U32.add(body_bit, end_bit)))

# The close of the burst: the PING answer arrived, so the sender stalled.
# The bytes behind the grant are the burst the new window allowed.

@unsafe
def debt_peer_pinged(stage: U32, fuel: Nat, +is_server: Bool, s: Socket, +buf: List<&2, U32>, +total: U32, +burst: U32, +ends: U32) -> IO(U32):
  match stage:
    case 1:
      do IO<U32>:
        s2 : Socket <- debt_peer_grant(s)
        debt_peer(0, fuel, is_server, (s2, HTTP.GotErr{0, "next"}), buf, total, debt_bound_of(burst), ends, debt_STAGE_GRANT(), 0, 0, 0, Nil{}, 0, 4)
    case _:
      debt_peer(0, fuel, is_server, (s, HTTP.GotErr{0, "next"}), buf, total, 0, ends, stage, 0, 0, 0, Nil{}, 0, 4)

# After a DATA frame that is not the end: trigger the lowering, add the
# frame to the burst, then grant what the body has left.

@unsafe
def debt_peer_stage(stage: U32, spent: Bool, fuel: Nat, +is_server: Bool, s: Socket, +buf: List<&2, U32>, +total: U32, +burst: U32, +ends: U32, +len: U32) -> IO(U32):
  match stage spent:
    case 0 True{}:
      do IO<U32>:
        s2 : Socket <- debt_peer_trigger(s)
        debt_peer(0, fuel, is_server, (s2, HTTP.GotErr{0, "next"}), buf, total, 0, ends, debt_STAGE_POST(), 0, 0, 0, Nil{}, 0, 4)
    case 0 False{}:
      debt_peer(0, fuel, is_server, (s, HTTP.GotErr{0, "next"}), buf, total, burst, ends, debt_STAGE_PRE(), 0, 0, 0, Nil{}, 0, 4)
    case 1 _:
      debt_peer(0, fuel, is_server, (s, HTTP.GotErr{0, "next"}), buf, total, (burst + len : U32), ends, debt_STAGE_POST(), 0, 0, 0, Nil{}, 0, 4)
    case _ _:
      do IO<U32>:
        s2 : Socket <- debt_peer_grant(s)
        debt_peer(0, fuel, is_server, (s2, HTTP.GotErr{0, "next"}), buf, total, burst, ends, debt_STAGE_GRANT(), 0, 0, 0, Nil{}, 0, 4)

# After a DATA frame: the end closes, any other frame takes the stage step.

@unsafe
def debt_peer_data(end: U32, fuel: Nat, +is_server: Bool, s: Socket, +buf: List<&2, U32>, +total: U32, +burst: U32, +ends: U32, +stage: U32, +len: U32) -> IO(U32):
  match end:
    case 1:
      do IO<U32>:
        s2 : Socket <- debt_peer_close(is_server, s)
        debt_peer_finish(debt_tag_of(is_server), s2, total, burst, (ends + 1 : U32))
    case _:
      debt_peer_stage(stage, debt_is_spent(total), fuel, is_server, s, buf, total, burst, ends, len)


def debt_tag_of(is_server: Bool) -> String:
  match is_server:
    case True{}:
      "server"
    case False{}:
      "client"

# The raw peer: phase 0 reads one frame, phase 1 keeps it and phase 2 acts
# on it. One def holds the chain because Bend rejects mutual recursion.
# @unsafe: the phase ping-pong does not shrink a structural argument; FUEL
# bounds the loop.

@unsafe
def debt_peer(ph: U32, fuel: Nat, +is_server: Bool, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, +bounded: U32, +ends: U32, +stage: U32, +typ: U32, +flags: U32, +sid: U32, +payload: List<&2, U32>, +end: U32, act: U32) -> IO(U32):
  match ph:
    case 0:
      match fuel:
        case 0n:
          (s0, g0) = got
          debt_peer_finish(debt_tag_of(is_server), s0, total, bounded, ends)
        case 1n+f:
          (s0, g0) = got
          do IO<U32>:
            got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
            debt_peer(1, f, is_server, got2, buf, total, bounded, ends, stage, 0, 0, 0, Nil{}, 0, 4)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          debt_peer_finish(debt_tag_of(is_server), s1, total, bounded, ends)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2, +flen2, +payload2}:
              debt_peer(2, fuel, is_server, (s1, HTTP.GotOk{frame, buf2}), buf2, total, bounded, ends, stage, typ2, flags2, sid2, payload2, debt_end_flag(flags2), debt_peer_act(typ2, flags2))
    case 2:
      match act:
        case 1:
          do IO<U32>:
            s2 : Socket <- debt_peer_ack(debt_s_of(got))
            debt_peer(0, fuel, is_server, (s2, HTTP.GotErr{0, "next"}), buf, total, bounded, ends, stage, 0, 0, 0, Nil{}, 0, 4)
        case 2:
          +len : U32 = HTTP.x_len32(payload)
          +t2 : U32 = (total + len : U32)
          debt_peer_data(end, fuel, is_server, debt_s_of(got), buf, t2, bounded, ends, stage, len)
        case 3:
          debt_peer_pinged(stage, fuel, is_server, debt_s_of(got), buf, total, bounded, ends)
        case _:
          debt_peer(0, fuel, is_server, got, buf, total, bounded, ends, stage, 0, 0, 0, Nil{}, 0, 4)
    case _:
      (s9, g9) = got
      debt_peer_finish(debt_tag_of(is_server), s9, total, bounded, ends)


def debt_s_of(got: Socket & HTTP.Got) -> Socket:
  (s, g) = got
  s

# The client preface is 24 bytes and is not a frame. Read until it is
# whole and answer the socket with the bytes behind it.

@unsafe
def debt_peer_app(r: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>) -> Socket & List<&2, U32>:
  match r:
    case (s, Fail{e}):
      (s, acc)
    case (s, Done{+chunk}):
      (s, List.append(&2, U32, acc, chunk))


def debt_is_pre_whole(+acc: List<&2, U32>) -> Bool:
  U32.is_ge(HTTP.x_len32(acc), debt_PREFACE_LEN())


@unsafe
def debt_peer_pre(fuel: Nat, got: Socket & List<&2, U32>) -> IO(Socket & List<&2, U32>):
  match got:
    case (s, +acc):
      debt_peer_pre_go(fuel, debt_is_pre_whole(acc), s, acc)


@unsafe
def debt_peer_pre_go(fuel: Nat, whole: Bool, s: Socket, +acc: List<&2, U32>) -> IO(Socket & List<&2, U32>):
  match fuel whole:
    case _ True{}:
      IO.pure(Socket & List<&2, U32>, (s, HTTP.x_drop32(debt_PREFACE_LEN(), acc)))
    case 0n _:
      IO.pure(Socket & List<&2, U32>, (s, acc))
    case 1n+f _:
      do IO<Socket & List<&2, U32>>:
        r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- TLS.tls_recv_bytes(s, 16384)
        debt_peer_pre(f, debt_peer_app(r, acc))

# --- scenario A: the library server sends, the raw peer is the client --


def debt_srv(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, debt_body()})


def debt_server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~debt_srv, l, debt_CERT(), debt_KEY())
    IO.pure(Unit, Unit{})

# The request block: a head needs :method and :path (RFC 9113 8.3.1).

def debt_req_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":method", "GET"}, HTTP.Hdr{":scheme", "https"}, HTTP.Hdr{":path", "/big"}])

# Writes the preface, which is not a frame.

def debt_send_pref(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, HTTP2.x_preface())
    IO.pure(Socket, debt_sock_of(w))


def debt_raw_client_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        s1 : Socket <- debt_send_pref(sock)
        s2 : Socket <- debt_send1(s1, HTTP2.x_t_settings(), 0, 0, debt_set_pay(debt_WIN0()))
        s3 : Socket <- debt_send1(s2, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, debt_req_block())
        debt_peer(0, debt_FUEL(), False{}, (s3, HTTP.GotErr{0, "next"}), Nil{}, 0, 0, 0, debt_STAGE_PRE(), 0, 0, 0, Nil{}, 0, 4)


def debt_raw_client_go(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(debt_HOST(), port)
    debt_raw_client_conn(conn)

# --- scenario B: the library client uploads, the raw peer is the server -


def debt_post() -> HTTP.Request:
  HTTP.Request{"POST", "/up", Nil{}, HTTP.body_flat(debt_body())}


def debt_cli_close(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt) -> IO(Unit):
  (s, r, st) = got
  do IO<Unit>:
    x : Unit <- TLS.tls_close(s)
    IO.pure(Unit, Unit{})


def debt_cli_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +port: U32) -> IO(Unit):
  match conn:
    case Fail{e}:
      IO.pure(Unit, Unit{})
    case Done{value}:
      (sock, st) = value
      do IO<Unit>:
        got : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTP2.client.request(sock, st, debt_HOST(), port, debt_post())
        debt_cli_close(got)


def debt_cli_go(+port: U32) -> IO(Unit):
  do IO<Unit>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(debt_HOST(), port)
    debt_cli_conn(conn, port)


def debt_raw_server_pre(pre: Socket & List<&2, U32>) -> IO(U32):
  (s2, acc) = pre
  debt_peer(0, debt_FUEL(), True{}, (s2, HTTP.GotErr{0, "next"}), acc, 0, 0, 0, debt_STAGE_PRE(), 0, 0, 0, Nil{}, 0, 4)


def debt_raw_server_conn(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        s1 : Socket <- debt_send1(sock, HTTP2.x_t_settings(), 0, 0, debt_set_pay(debt_WIN0()))
        pre : Socket & List<&2, U32> <- debt_peer_pre(64n, (s1, Nil{}))
        debt_raw_server_pre(pre)


def debt_raw_server_go(l: Listener) -> IO(U32):
  do IO<U32>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, debt_CERT(), debt_KEY())
    debt_raw_server_conn(m)

# --- the two scenarios in one run -------------------------------------


def debt_main_go(a: Listener & U32, b: Listener & U32) -> IO(U32):
  (la, +pa) = a
  (lb, +pb) = b
  do IO<U32>:
    ca : Chan(Unit) <- IO.fork(Unit, debt_server_side(la))
    +face : U32 <- debt_raw_client_go(pa)
    cb : Chan(Unit) <- IO.fork(Unit, debt_cli_go(pb))
    +upload : U32 <- debt_raw_server_go(lb)
    +total : U32 = U32.add(face, upload)
    return total


# --- soma final: 15 + 3 + 5 + 9 + 6 = 38 ---
def main() -> IO(U32):
  do IO<U32>:
    a : Listener & U32 <- listen_any(32n, ack_PORT())
    +sa : U32 <- ack_run(a)
    b : Listener & U32 <- listen_any(32n, mid_PORT())
    +sm : U32 <- mid_run(b)
    c : Listener & U32 <- listen_any(32n, size_PORT())
    +ss : U32 <- size_run(c)
    d : Listener & U32 <- listen_any(32n, win_PORT())
    +sw : U32 <- win_run(d)
    e : Listener & U32 <- listen_any(32n, debt_PORT())
    f : Listener & U32 <- listen_any(32n, (debt_PORT() + 1 : U32))
    +sd : U32 <- debt_main_go(e, f)
    +total : U32 = U32.add(sa, U32.add(sm, U32.add(ss, U32.add(sw, sd))))
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|38