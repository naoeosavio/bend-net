# Cenário A (big): janela anunciada grande, corpo inteiro sem WINDOW_UPDATE. Vale 7.
# Cenário B (step): janela menor que um chunk, peer concede STEP por quadro. Vale 6.
# Soma final 13. Dois servidores em sequência, bases PORT distintas.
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
  18854

def WS_PORT() -> U32:
  18780

# Janela anunciada do cenário A, corpo metade da janela.
def WIN() -> U32:
  524288

def BODY() -> U32:
  262144

def FUEL() -> Nat:
  64n

# Corpo do cenário B, passo de crédito e janela inicial.
def WS_BODY() -> U32:
  200000

def STEP() -> U32:
  4000

def INIT_WIN() -> U32:
  65535

def ACC_HEAD() -> U32:
  1

def ACC_WIN() -> U32:
  2

def ACC_INIT() -> U32:
  4

def ACC_ORDER() -> U32:
  8

def ACC_END() -> U32:
  16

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

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def is_end(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream())

def fill_go(+n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      fill_go(p, b, b <> acc)

def srv_body() -> List<&2, U32>:
  fill_go(U32.to_nat(BODY()), 120, Nil{})

def srv(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, srv_body()})

def set_pay(+v: U32) -> List<&2, U32>:
  List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v))

def req_block() -> List<&2, U32>:
  HTTP2.x_block([HTTP.Hdr{":method", "GET"}, HTTP.Hdr{":path", "/big"}, HTTP.Hdr{":scheme", "https"}])

def send1(s: Socket, +typ: U32, +flags: U32, +sid: U32, +pay: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, typ, flags, sid, pay)
    IO.pure(Socket, sock_of(w))

def send_pref(s: Socket) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, HTTP2.x_preface())
    IO.pure(Socket, sock_of(w))

def finish(s: Socket, +total: U32, +oversize: U32, done: Bool) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +whole : U32 = weigh(U32.is_eq(total, BODY()), 1)
    +limit : U32 = weigh(U32.is_eq(oversize, 0), 2)
    +fin : U32 = weigh(done, 4)
    IO.pure(U32, U32.add(whole, U32.add(limit, fin)))

def frame_ok(+sid: U32, +pay: List<&2, U32>, +oversize: U32) -> U32:
  U32.add(oversize, b2u(U32.is_gt(HTTP.x_len32(pay), HTTP2.x_max_send())))

@unsafe
def peer_loop(fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, +oversize: U32) -> IO(U32):
  match fuel:
    case 0n:
      (s0, g0) = got
      finish(s0, total, oversize, False{})
    case 1n+f:
      (s1, g1) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s1, buf)
        peer_frame(f, got2, buf, total, oversize)

@unsafe
def peer_frame(fuel: Nat, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, +oversize: U32) -> IO(U32):
  (s, g) = got
  match g:
    case HTTP.GotErr{code, msg}:
      finish(s, total, oversize, False{})
    case HTTP.GotOk{+frame, +buf2}:
      match frame:
        case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
          match typ:
            case 4:
              do IO<U32>:
                s2 : Socket <- ack_settings(s, flags)
                peer_loop(fuel, (s2, HTTP.GotErr{0, "next"}), buf2, total, oversize)
            case 0:
              do IO<U32>:
                +t2 : U32 = (total + HTTP.x_len32(payload) : U32)
                +o2 : U32 = frame_ok(sid, payload, oversize)
                end_go(is_end(flags), s, buf2, fuel, t2, o2)
            case _:
              peer_loop(fuel, (s, HTTP.GotErr{0, "next"}), buf2, total, oversize)

def end_go(fin: Bool, s: Socket, +buf: List<&2, U32>, fuel: Nat, +total: U32, +oversize: U32) -> IO(U32):
  match fin:
    case True{}:
      finish(s, total, oversize, True{})
    case False{}:
      peer_loop(fuel, (s, HTTP.GotErr{0, "next"}), buf, total, oversize)

def ack_go(s: Socket, is_fresh: Bool) -> IO(Socket):
  match is_fresh:
    case True{}:
      send1(s, HTTP2.x_t_settings(), HTTP2.x_f_ack(), 0, Nil{})
    case False{}:
      IO.pure(Socket, s)

def ack_settings(s: Socket, +flags: U32) -> IO(Socket):
  ack_go(s, U32.is_eq(U32.and(flags, HTTP2.x_f_ack()), 0))

def peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_pref(sock)
    s2 : Socket <- send1(s1, HTTP2.x_t_settings(), 0, 0, set_pay(WIN()))
    s3 : Socket <- send1(s2, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(WIN()))
    s4 : Socket <- send1(s3, HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), 1, req_block())
    peer_loop(FUEL(), (s4, HTTP.GotErr{0, "next"}), Nil{}, 0, 0)

def peer_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      peer_go(sock)

def peer(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <- TLS.tls_connect_insecure(HOST(), port)
    peer_conn(conn)

def server_side(l: Listener) -> IO(Unit):
  do IO<Unit>:
    x : Unit <- HTTP2.server.concurrent(~srv, l, CERT(), KEY())
    IO.pure(Unit, Unit{})

def wb_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(Unit) <- IO.fork(Unit, server_side(l))
    +score : U32 <- peer(port)
    return score

def le_go(le: Bool, +a: U32, +b: U32) -> U32:
  match le:
    case True{}:
      a
    case False{}:
      b

def u32_min(+a: U32, +b: U32) -> U32:
  le_go(U32.is_le(a, b), a, b)

@unsafe
def body_go(+n: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0:
      acc
    case _:
      body_go((n - 1 : U32), U32.and((n - 1 : U32), 255) <> acc)

def big_body() -> List<&2, U32>:
  body_go(WS_BODY(), Nil{})

def bit_ok(+acc: U32, +bit: U32) -> Bool:
  U32.is_eq(U32.and(acc, bit), bit)

def bytes_go(+pay: List<&2, U32>, +i: U32) -> Bool:
  match pay:
    case Nil{}:
      True{}
    case +h <> t:
      Bool.and(U32.is_eq(h, U32.and(i, 255)), bytes_go(t, (i + 1 : U32)))

def bytes_ok(+pay: List<&2, U32>, +i: U32) -> Bool:
  bytes_go(pay, i)

def win_go(in_credit: Bool, total: U32, allowed: U32, +len: U32) -> Bool:
  match in_credit:
    case False{}:
      False{}
    case True{}:
      U32.is_le(len, U32.sub(allowed, total))

def win_ok(+total: U32, +allowed: U32, +len: U32) -> Bool:
  win_go(U32.is_le(total, allowed), total, allowed, len)

def init_go(under: Bool, total: U32, +len: U32) -> Bool:
  match under:
    case False{}:
      True{}
    case True{}:
      U32.is_eq(len, u32_min(HTTP2.x_max_send(), U32.sub(INIT_WIN(), total)))

def init_ok(+total: U32, +len: U32) -> Bool:
  init_go(U32.is_lt(total, INIT_WIN()), total, len)

def end_ok(+flags: U32, +len: U32, total: U32) -> Bool:
  Bool.and(U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream()), Bool.and(U32.is_eq(len, 0), U32.is_eq(total, WS_BODY())))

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

def data_bits(+flags: U32, +payload: List<&2, U32>, +total: U32, +allowed: U32) -> U32:
  +len : U32 = HTTP.x_len32(payload)
  U32.or(weigh(win_ok(total, allowed, len), ACC_WIN()), U32.or(weigh(init_ok(total, len), ACC_INIT()), U32.or(weigh(bytes_ok(payload, total), ACC_ORDER()), weigh(end_ok(flags, len, total), ACC_END()))))

def acc_of_frame(+acc: U32, +typ: U32, +flags: U32, +payload: List<&2, U32>, total: U32, allowed: U32) -> U32:
  match typ:
    case 1:
      U32.or(acc, head_bit(payload))
    case 0:
      U32.or(acc, data_bits(flags, payload, total, allowed))
    case _:
      acc

def total_of(+total: U32, +typ: U32, +payload: List<&2, U32>) -> U32:
  match typ:
    case 0:
      (total + HTTP.x_len32(payload) : U32)
    case _:
      total

def ws_is_end(+typ: U32, +flags: U32) -> Bool:
  Bool.and(U32.is_eq(typ, 0), U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream()))

def next_grant(+total: U32, +allowed: U32) -> Bool:
  Bool.and(U32.is_eq(total, allowed), U32.is_lt(total, WS_BODY()))

def step_of(grant: Bool, +allowed: U32) -> U32:
  match grant:
    case True{}:
      (allowed + STEP() : U32)
    case False{}:
      allowed

def sock_of_got(m: Socket & HTTP.Got) -> Socket:
  (s, g) = m
  s

def peer_grant(got: Socket & HTTP.Got, +buf: List<&2, U32>) -> IO(Socket & HTTP.Got):
  (s, g) = got
  do IO<Socket & HTTP.Got>:
    w1 : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(STEP()))
    w2 : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock_of(w1), HTTP2.x_t_wu(), 0, 1, HTTP.x_be32(STEP()))
    IO.pure(Socket & HTTP.Got, (sock_of(w2), g))

def peer_credit(grant: Bool, got: Socket & HTTP.Got, +buf: List<&2, U32>) -> IO(Socket & HTTP.Got):
  match grant:
    case False{}:
      IO.pure(Socket & HTTP.Got, got)
    case True{}:
      peer_grant(got, buf)

def peer_stop(s: Socket, +total: U32, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +bits : U32 = U32.add(weigh(bit_ok(acc, ACC_HEAD()), 1), U32.add(weigh(bit_ok(acc, ACC_WIN()), 1), U32.add(weigh(bit_ok(acc, ACC_INIT()), 1), U32.add(weigh(bit_ok(acc, ACC_ORDER()), 1), weigh(bit_ok(acc, ACC_END()), 1)))))
    IO.pure(U32, (bits + weigh(U32.is_eq(total, WS_BODY()), 1) : U32))

def ph_of(done: Bool) -> U32:
  match done:
    case True{}:
      2
    case False{}:
      0

@unsafe
def peer_read(ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, +allowed: U32, +grant: Bool, +acc: U32) ->
  IO(U32):
  match ph:
    case 0:
      (s1, g1) = got
      +allowed2 : U32 = step_of(grant, allowed)
      do IO<U32>:
        w : Socket & HTTP.Got <- peer_credit(grant, (s1, g1), buf)
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(sock_of_got(w), buf)
        peer_read(1, got2, buf, total, allowed2, False{}, acc)
    case 1:
      (s2, g2) = got
      match g2:
        case HTTP.GotErr{code, msg}:
          peer_stop(s2, total, acc)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid,+flen, +payload}:
              +total2 : U32 = total_of(total, typ, payload)
              +acc2 : U32 = acc_of_frame(acc, typ, flags, payload, total, allowed)
              peer_read(ph_of(ws_is_end(typ, flags)), (s2, HTTP.GotOk{frame, buf2}), buf2, total2, allowed, next_grant(total2, allowed), acc2)
    case _:
      (s3, g3) = got
      peer_stop(s3, total, acc)

def ws_peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), WS_PORT(), "GET", "/big", Nil{})
    +flags : U32 = (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32)
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), flags, 1, head)
    peer_read(0, (sock_of(sent), HTTP.GotErr{0, "next"}), Nil{}, 0, INIT_WIN(), False{}, 0)

def ws_peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      ws_peer_go(sock)

def ws_peer(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    ws_peer_conn(conn)

def ws_big(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, big_body()})

def ws_server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~ws_big, l, CERT(), KEY())
    return "up"

def ws_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, ws_server_side(l))
    +score : U32 <- ws_peer(port)
    return score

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
    +s1 : U32 <- wb_run(b1)
    b2 : Listener & U32 <- listen_any(32n, WS_PORT())
    +s2 : U32 <- ws_run(b2)
    +total : U32 = (s1 + s2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|13
