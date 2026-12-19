# Camada de frames H2: maior valido vivo, alem do MAX vivo, walk puro e mini leitor.
# Quatro cenarios em sequencia, um harness so.
# - Big (frame_big): peer cru manda DATA de 16384 (x_max_frame) contra o
#   concurrent; conta WU da conexao, head 200 e corpo 16384 no END. 3 pontos.
# - Over (frame_over): HEADERS de 16385 passa o cap e o concurrent responde
#   GOAWAY 6 antes de ler payload. 1 ponto.
# - Exact (frame_exact): walk puro sem copia (frame sozinho, com resto,
#   payload igual, short asks, header vazio, pad, SETTINGS, 16384 e 413). 14 pontos.
# - Read (frame_read): contrato puro do parse (NeedMore, roundtrip, 413, pad,
#   prioridade, sid acima de 127) mais peca >300. 1 ponto.
# Golden 19 = 3 + 1 + 14 + 1.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def BIG_PORT() -> U32:
  18794

def OVER_PORT() -> U32:
  18651

def TRIES() -> Nat:
  32n

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

def BODY() -> U32:
  16384

def ACC_WU() -> U32:
  1

def ACC_HEAD() -> U32:
  2

def ACC_BODY() -> U32:
  4

def OVER() -> U32:
  16385

def FRAME_SIZE() -> U32:
  6

def GOAWAY() -> U32:
  7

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

# --- big: o maior DATA valido ---

def fill_go(+n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      fill_go(p, b, b <> acc)

def fill(+n: U32, +b: U32) -> List<&2, U32>:
  fill_go(U32.to_nat(n), b, Nil{})

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def sock_of_got(m: Socket & HTTP.Got) -> Socket:
  (s, g) = m
  s

def wu_bit(+sid: U32, +payload: List<&2, U32>) -> U32:
  +is_conn : Bool = U32.is_eq(sid, 0)
  +is_inc : Bool = U32.is_eq(HTTP2.x_be32_rd(payload), BODY())
  weigh(Bool.and(is_conn, is_inc), ACC_WU())

def head_bit_go(dec: Result<&1, &1, U32 & String, HTTP.Head & HTTP.Tab>) -> U32:
  match dec:
    case Fail{e}:
      0
    case Done{(+head, t)}:
      match head:
        case HTTP.Head{+status, +headers}:
          weigh(U32.is_eq(status, 200), ACC_HEAD())

def head_bit(+payload: List<&2, U32>) -> U32:
  head_bit_go(HTTP2.x_resp.decode(payload, HTTP2.x_tab.empty()))

def body_bit(+flags: U32, +flen: U32, +payload: List<&2, U32>) -> U32:
  +end : Bool = U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream())
  weigh(Bool.and(end, U32.is_eq(flen, 4)), weigh(U32.is_eq(HTTP2.x_be32_rd(payload), BODY()), ACC_BODY()))

def frame_bits(+typ: U32, +sd: U32, +flags: U32, +flen: U32, +payload: List<&2, U32>) -> U32:
  match typ:
    case 8:
      wu_bit(sd, payload)
    case 1:
      head_bit(payload)
    case 0:
      body_bit(flags, flen, payload)
    case _:
      0

def is_end(+typ: U32, +flags: U32) -> Bool:
  Bool.and(U32.is_eq(typ, 0), U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream()))

def ph_of(done: Bool) -> U32:
  match done:
    case True{}:
      2
    case False{}:
      0

def peer_stop(s: Socket, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +bits : U32 = U32.add(weigh(bit_ok(acc, ACC_WU()), 1), U32.add(weigh(bit_ok(acc, ACC_HEAD()), 1), weigh(bit_ok(acc, ACC_BODY()), 1)))
    IO.pure(U32, bits)

@unsafe
def peer_read(ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +acc: U32) -> IO(U32):
  match ph:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        peer_read(1, got2, buf, acc)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          peer_stop(s1, acc)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sd, +flen, +payload}:
              +acc2 : U32 = U32.or(acc, frame_bits(typ, sd, flags, flen, payload))
              peer_read(ph_of(is_end(typ, flags)), (s1, HTTP.GotOk{frame, buf2}), buf2, acc2)
    case _:
      (s2, g2) = got
      peer_stop(s2, acc)

def peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), BIG_PORT(), "POST", "/big", Nil{})
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head)
    up : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock_of(sent), HTTP2.x_t_data(), HTTP2.x_f_end_stream(), 1, fill(BODY(), 97))
    peer_read(0, (sock_of(up), HTTP.GotErr{0, "next"}), Nil{}, 0)

def peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      peer_go(sock)

def peer(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    peer_conn(conn)

def count_h(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, HTTP.x_be32(HTTP.x_len32(body))})

def big_server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~count_h, l, CERT(), KEY())
    return "up"

# --- over: o frame alem do MAX ---

def bytes_go(n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      bytes_go(p, b, b <> acc)

def bytes(n: Nat, +b: U32) -> List<&2, U32>:
  bytes_go(n, b, Nil{})

def over_body() -> List<&2, U32>:
  bytes(U32.to_nat(OVER()), 120)

def req_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":method", "GET"}, HTTP.Hdr{":path", "/"}, HTTP.Hdr{":scheme", "https"}])

def wire() -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_preface(), HTTP2.x_frame_write(HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, List.append(&2, U32, req_block(), over_body())))

def ok(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, Nil{}})

def over_server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~ok, l, CERT(), KEY())
    IO.pure(Unit, Unit{})

def goaway_size(frame: HTTP.Frame) -> U32:
  match frame:
    case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
      b2u(Bool.and(U32.is_eq(typ, GOAWAY()), U32.is_eq(HTTP2.x_be32_rd(HTTP.x_drop32(4, payload)), FRAME_SIZE())))

@unsafe
def scan(phase: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +score: U32) -> IO(U32):
  match phase:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        scan(1, got2, buf, score)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          do IO<U32>:
            x : Unit <- TLS.tls_close(s1)
            IO.pure(U32, score)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ2, +flags2, +sid2, +flen2, +payload2}:
              do IO<U32>:
                +score2 : U32 = (score + goaway_size(frame) : U32)
                scan(0, (s1, HTTP.GotOk{frame, buf2}), buf2, score2)
    case _:
      (s9, g9) = got
      do IO<U32>:
        x : Unit <- TLS.tls_close(s9)
        IO.pure(U32, score)

def scan_from(got: Socket & HTTP.Got) -> IO(U32):
  scan(0, got, Nil{}, 0)

def send(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r0) = m
  match r0:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{u}:
      do IO<U32>:
        got : Socket & HTTP.Got <- HTTP2.x_read_frame(s, Nil{})
        scan_from(got)

def dialed(m: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match m:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(sock, wire())
        send(w)

def over_client(port: U32) -> IO(U32):
  do IO<U32>:
    m : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(HOST(), port)
    dialed(m)

# --- exact: o walk puro ---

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

def one() -> List<&2, U32>:
  [0, 0, 3, 0, 0, 0, 0, 0, 1, 104, 105, 106]

def two() -> List<&2, U32>:
  [0, 0, 1, 0, 0, 0, 0, 0, 3, 200]

def one_two() -> List<&2, U32>:
  HTTP.x_cat.go(List.reverse(&2, U32, one()), two())

def padded() -> List<&2, U32>:
  [0, 0, 4, 0, 8, 0, 0, 0, 1, 1, 0, 104, 105]

def bad_pad() -> List<&2, U32>:
  [0, 0, 3, 0, 8, 0, 0, 0, 1, 200, 104, 105]

def ex_settings() -> List<&2, U32>:
  [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 4, 0]

@unsafe
def ex_fill(n: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0:
      acc
    case _:
      ex_fill((n - 1 : U32), 97 <> acc)

def rest_of(out: HTTP.UnitOut) -> List<&2, U32>:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      rest
    case _:
      Nil{}

def unit_len(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      HTTP.x_len32(unit)
    case _:
      0

def rest_len(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      HTTP.x_len32(rest)
    case _:
      0

def payload_of(+f: HTTP.Frame) -> List<&2, U32>:
  match f:
    case HTTP.Frame{+typ, +flags, +sid, +len, +payload}:
      payload

def flags_of_frame(+f: HTTP.Frame) -> U32:
  match f:
    case HTTP.Frame{+typ, +flags, +sid, +len, +payload}:
      flags

def settings_iw_frame(+f: HTTP.Frame) -> U32:
  match f:
    case HTTP.Frame{+typ, +flags, +sid, +len, +payload}:
      HTTP2.x_settings.iw_of(payload, 0)

def pay(out: HTTP.UnitOut) -> List<&2, U32>:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      payload_of(HTTP2.x_frame_of(unit))
    case _:
      Nil{}

def flags_of(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      flags_of_frame(HTTP2.x_frame_of(unit))
    case _:
      0

def settings_iw(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      settings_iw_frame(HTTP2.x_frame_of(unit))
    case _:
      0

def need_missing(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.NeedMore{missing, rest}:
      missing
    case _:
      0

def need_rest_len(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.NeedMore{missing, +rest}:
      HTTP.x_len32(rest)
    case _:
      0

def is_bad_pad(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Bad{code, msg}:
      U32.mul(b2u(U32.is_eq(code, 1)), b2u(String.eq(msg, "bad padding")))
    case _:
      0

def is_bad_413(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Bad{code, msg}:
      U32.mul(b2u(U32.is_eq(code, 413)), b2u(String.eq(msg, "frame too large")))
    case _:
      0

def body_len(+out: HTTP.UnitOut) -> U32:
  HTTP.x_len32(HTTP2.x_data_body(pay(out), flags_of(out)))

def c1() -> U32:
  U32.mul(b2u(U32.is_eq(unit_len(HTTP2.x_parse(one())), 12)), b2u(U32.is_eq(rest_len(HTTP2.x_parse(one())), 0)))

def c2() -> U32:
  +out : HTTP.UnitOut = HTTP2.x_parse(one_two())
  U32.mul(b2u(U32.is_eq(unit_len(out), 12)), b2u(U32.is_eq(rest_len(out), 10)))

def c3() -> U32:
  bytes_eq(pay(HTTP2.x_parse(one())), [104, 105, 106])

def c4() -> U32:
  bytes_eq(pay(HTTP2.x_parse(one_two())), [104, 105, 106])

def c6() -> U32:
  +out : HTTP.UnitOut = HTTP2.x_parse(one_two())
  +rest : List<&2, U32> = rest_of(out)
  U32.mul(b2u(U32.is_eq(unit_len(HTTP2.x_parse(rest)), 10)), b2u(U32.is_eq(rest_len(HTTP2.x_parse(rest)), 0)))

def c7() -> U32:
  +hd : List<&2, U32> = HTTP.x_take32(9, one())
  +out : HTTP.UnitOut = HTTP2.x_parse(hd)
  U32.mul(b2u(U32.is_eq(need_missing(out), 3)), b2u(U32.is_eq(need_rest_len(out), 0)))

def c8() -> U32:
  +out : HTTP.UnitOut = HTTP2.x_parse(Nil{})
  U32.mul(b2u(U32.is_eq(need_missing(out), 9)), b2u(U32.is_eq(need_rest_len(out), 0)))

def c9() -> U32:
  +short : List<&2, U32> = HTTP.x_take32(11, one())
  +out : HTTP.UnitOut = HTTP2.x_parse(short)
  U32.mul(b2u(U32.is_eq(need_missing(out), 1)), b2u(U32.is_eq(need_rest_len(out), 2)))

def c10() -> U32:
  U32.mul(b2u(U32.is_eq(unit_len(HTTP2.x_parse(padded())), 13)), b2u(U32.is_eq(body_len(HTTP2.x_parse(padded())), 2)))

def c11() -> U32:
  is_bad_pad(HTTP2.x_parse(bad_pad()))

def c12() -> U32:
  b2u(U32.is_eq(settings_iw(HTTP2.x_parse(ex_settings())), 1024))

def c13() -> U32:
  +big : List<&2, U32> = HTTP2.x_frame_write(0, 0, 1, ex_fill(16384, Nil{}))
  +out : HTTP.UnitOut = HTTP2.x_parse(big)
  U32.mul(b2u(U32.is_eq(unit_len(out), 16393)), b2u(U32.is_eq(HTTP.x_len32(pay(out)), 16384)))

def c14() -> U32:
  bytes_eq(rest_of(HTTP2.x_parse(one_two())), two())

def c15() -> U32:
  is_bad_413(HTTP2.x_parse(HTTP2.x_frame_write.hdr(16385, 0, 0, 1)))

def exact_total() -> U32:
  (c1() + c2() + c3() + c4() + c6() + c7() + c8() + c9() + c10() + c11() + c12() + c13() + c14() + c15() : U32)

# --- read: o mini leitor ---

def is_need_more(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.NeedMore{missing, rest}:
      1
    case _:
      0

def need_exact(out: HTTP.UnitOut, want: U32) -> U32:
  match out:
    case HTTP.NeedMore{missing, rest}:
      b2u(U32.is_eq(missing, want))
    case _:
      0

def rd_is_bad_413(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Bad{code, msg}:
      b2u(U32.is_eq(code, 413))
    case _:
      0

def frame_payload_len(frame: HTTP.Frame) -> U32:
  match frame:
    case HTTP.Frame{typ, flags, sid,+flen, payload}:
      HTTP.x_len32(payload)

def frame_sid_of(frame: HTTP.Frame) -> U32:
  match frame:
    case HTTP.Frame{typ, flags, sid,+flen, payload}:
      sid

def frame_len(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{unit, fin, rest}:
      frame_payload_len(HTTP2.x_frame_of(unit))
    case _:
      0

def frame_sid(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{unit, fin, rest}:
      frame_sid_of(HTTP2.x_frame_of(unit))
    case _:
      0

def frame_rest(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{unit, fin, rest}:
      HTTP.x_len32(rest)
    case _:
      0

def data_frame() -> List<&2, U32>:
  HTTP2.x_frame_write(0, 1, 1, [104, 105])

def v_empty() -> U32:
  need_exact(HTTP2.x_parse(Nil{}), 9)

def v_half_header() -> U32:
  need_exact(HTTP2.x_parse([0, 0, 4, 0, 0, 0, 0, 1]), 1)

def v_short_payload() -> U32:
  is_need_more(HTTP2.x_parse(HTTP.x_drop32(1, data_frame())))

def v_roundtrip() -> U32:
  +out = HTTP2.x_parse(data_frame())
  (frame_len(out) + frame_sid(out) + frame_rest(out) : U32)

def v_over_cap() -> U32:
  rd_is_bad_413(HTTP2.x_parse([0, 64, 1, 0, 0, 0, 0, 0, 0]))

def data_body_of(frame: HTTP.Frame) -> U32:
  match frame:
    case HTTP.Frame{typ, flags, sid,+flen, payload}:
      HTTP.x_len32(HTTP2.x_data_body(payload, flags))

def data_body_len(out: HTTP.UnitOut) -> U32:
  match out:
    case HTTP.Got{unit, fin, rest}:
      data_body_of(HTTP2.x_frame_of(unit))
    case _:
      0

def v_padded_strip() -> U32:
  +out = HTTP2.x_parse(HTTP2.x_frame_write(0, 8, 1, [1, 0, 104, 105]))
  b2u(Bool.and(U32.is_eq(frame_len(out), 4), U32.is_eq(data_body_len(out), 2)))

def v_priority_strip() -> U32:
  frame_len(HTTP2.x_parse(HTTP2.x_frame_write(0, 32, 1, [0, 0, 0, 0, 0, 104])))

def sid_frame(sid: U32) -> List<&2, U32>:
  HTTP2.x_frame_write(0, 0, sid, Nil{})

def v_sid_above_127() -> U32:
  (b2u(U32.is_eq(frame_sid(HTTP2.x_parse(sid_frame(129))), 129))
    + b2u(U32.is_eq(frame_sid(HTTP2.x_parse(sid_frame(255))), 255))
    + b2u(U32.is_eq(frame_sid(HTTP2.x_parse(sid_frame(2147483647))), 2147483647)) : U32)

def chk_parser() -> U32:
  (v_empty() + v_half_header() + v_short_payload() + v_roundtrip() + v_over_cap()
    + v_padded_strip() + v_priority_strip() + v_sid_above_127() : U32)

def pads_go(n: Nat, acc: List<&2, HTTP.Hdr>) -> List<&2, HTTP.Hdr>:
  match n:
    case 0n:
      acc
    case 1n+k:
      HTTP.Hdr{"x-pad",
        "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv"} <> pads_go(k, acc)

def pads(n: Nat) -> List<&2, HTTP.Hdr>:
  pads_go(n, Nil{})

def rd_head_block() -> List<&2, HTTP.Hdr>:
  HTTP.Hdr{":status", "200"} <> (pads(8n))

def chk_pieces() -> U32:
  b2u(U32.is_gt(HTTP.x_len32(HTTP2.x_block(rd_head_block())), 300))

def read_score() -> U32:
  +score : U32 = (chk_parser() + chk_pieces() : U32)
  b2u(U32.is_eq(score, 13))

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

def big_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, big_server_side(l))
    +score : U32 <- peer(port)
    return score

def over_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    c : Chan(Unit) <- IO.fork(Unit, over_server_side(l))
    +total : U32 <- over_client(port)
    return total

def main() -> IO(U32):
  do IO<U32>:
    bb : Listener & U32 <- listen_any(32n, BIG_PORT())
    bo : Listener & U32 <- listen_any(32n, OVER_PORT())
    +e : U32 = exact_total()
    +r : U32 = read_score()
    +b : U32 <- big_run(bb)
    +o : U32 <- over_run(bo)
    +total : U32 = (e + r + b + o : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|19
