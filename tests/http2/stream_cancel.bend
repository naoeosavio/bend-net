# io (stream_cancel): cancelamentos na forma stream (server.stream.once + server.stream.concurrent).
# Cenario 1 (rst_credit): o handler cancela no corpo; o servidor responde
# RST_STREAM 8 e credita a janela da conexao com 32768. Vale 5.
# Cenario 2 (stream_continue): Continue na cabeca de um GET ja terminado
# reseta so o stream 1; o POST no stream 3 ainda recebe 200. Vale 2.
# Dourado total: 5 + 2 = 7.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_RST() -> U32:
  18792

def PORT_CONT() -> U32:
  18549

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

# O corpo: dois quadros de 16384, abaixo da janela 65535 do par.
def BODY() -> U32:
  16384

# O credito que os dois quadros somam: o cancelado e o perdido.
def WU_INC() -> U32:
  32768

# Os quadros que o par le: SETTINGS do servidor, ACK, reset e WU.
def READS() -> U32:
  4

# CANCEL, o codigo RST_STREAM de um stream que o handler descarta.
def CANCEL() -> U32:
  8

def ACC_WU() -> U32:
  1

def ACC_RST() -> U32:
  2

def C_ACC_RST() -> U32:
  1

def C_ACC_RESP() -> U32:
  2

# O stream que o handler cancela, e o que continua vivo.
def CANCEL_SID() -> U32:
  1

def ALIVE_SID() -> U32:
  3

# Quadros que o par le antes de desistir.
def FUEL() -> Nat:
  16n

def hello() -> String:
  "hello"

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

# A WU de conexao do quadro cancelado: sid 0 e o credito todo.
def conn_bit(+sid: U32, +payload: List<&2, U32>) -> U32:
  +is_conn : Bool = U32.is_eq(sid, 0)
  +is_inc : Bool = U32.is_eq(HTTP2.x_be32_rd(payload), WU_INC())
  weigh(Bool.and(is_conn, is_inc), ACC_WU())

# O RST do stream, e o codigo CANCEL da secao 6.4 da RFC 9113.
def rst_bit(+sid: U32, +payload: List<&2, U32>) -> U32:
  +is_sid : Bool = U32.is_eq(sid, 1)
  +is_code : Bool = U32.is_eq(HTTP2.x_be32_rd(payload), CANCEL())
  weigh(Bool.and(is_sid, is_code), ACC_RST())

def frame_bit(+typ: U32, +sid: U32, +payload: List<&2, U32>) -> U32:
  match typ:
    case 8:
      conn_bit(sid, payload)
    case 3:
      rst_bit(sid, payload)
    case _:
      0

# Um quadro de tipo que este corpo nao deve ver: resposta, GOAWAY ou
# DATA. Os dois quadros do aperto (SETTINGS e ACK) passam.
def bad_of(+typ: U32) -> U32:
  match typ:
    case 4:
      0
    case 8:
      0
    case 3:
      0
    case _:
      1

def wu_count(+typ: U32, +sid: U32) -> U32:
  match typ:
    case 8:
      weigh(U32.is_eq(sid, 0), 1)
    case _:
      0

def wu_stream(+typ: U32, +sid: U32) -> U32:
  match typ:
    case 8:
      weigh(U32.is_eq(sid, 1), 1)
    case _:
      0

# A proxima fase: le ate o combustivel acabar, entao para.
def ph_next(+fuel: U32) -> U32:
  match fuel:
    case 1:
      2
    case _:
      0

def peer_stop(s: Socket, +wus: U32, +wus1: U32, +bad: U32, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +bits : U32 = U32.add(weigh(bit_ok(acc, ACC_WU()), 1), weigh(bit_ok(acc, ACC_RST()), 1))
    +counts : U32 = U32.add(weigh(U32.is_eq(wus, 1), 1), U32.add(weigh(U32.is_eq(wus1, 0), 1), weigh(U32.is_eq(bad, 0), 1)))
    IO.pure(U32, (bits + counts : U32))

# Fase 0 le um quadro, fase 1 pontua, e o combustivel limita a conta.
# shortcut: @unsafe, porque as fases nao encolhem um argumento.
@unsafe
def peer_read(ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +fuel: U32, +wus: U32, +wus1: U32, +bad: U32, +acc: U32) ->
  IO(U32):
  match ph:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        peer_read(1, got2, buf, fuel, wus, wus1, bad, acc)
    case 1:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          peer_stop(s1, wus, wus1, bad, acc)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
              +wus2 : U32 = (wus + wu_count(typ, sid) : U32)
              +wus12 : U32 = (wus1 + wu_stream(typ, sid) : U32)
              +bad2 : U32 = (bad + bad_of(typ) : U32)
              +acc2 : U32 = U32.or(acc, frame_bit(typ, sid, payload))
              peer_read(ph_next(fuel), (s1, HTTP.GotOk{frame, buf2}), buf2, (fuel - 1 : U32), wus2, wus12, bad2, acc2)
    case _:
      (s2, g2) = got
      peer_stop(s2, wus, wus1, bad, acc)

def peer_tail(sock: Socket) -> IO(U32):
  do IO<U32>:
    up : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_data(), 0, 1, fill(BODY(), 97))
    up2 : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock_of(up), HTTP2.x_t_data(), 0, 1, fill(BODY(), 98))
    peer_read(0, (sock_of(up2), HTTP.GotErr{0, "next"}), Nil{}, READS(), 0, 0, 0, 0)

def peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), PORT_RST(), "POST", "/cancel", Nil{})
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), 1, head)
    peer_tail(sock_of(sent))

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

# --- o lado continua: Continue na cabeca, RespondEarly no corpo ---

def sent_seed(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket & HTTP.Got:
  (s, r) = m
  match r:
    case Fail{(code, msg)}:
      (s, HTTP.GotErr{code, msg})
    case Done{u}:
      (s, HTTP.GotErr{0, "next"})

def acc_full() -> U32:
  (C_ACC_RST() + C_ACC_RESP() : U32)

def is_full(+acc: U32) -> Bool:
  U32.is_eq(U32.and(acc, acc_full()), acc_full())

def next_phase(is_done: Bool) -> U32:
  match is_done:
    case True{}:
      2
    case False{}:
      0

def score_of(+acc: U32) -> U32:
  U32.add(b2u(U32.is_eq(U32.and(acc, C_ACC_RST()), C_ACC_RST())), b2u(U32.is_eq(U32.and(acc, C_ACC_RESP()), C_ACC_RESP())))

# RST_STREAM 8 no CANCEL_SID.
def rst_ok(+typ: U32, +sid: U32, +payload: List<&2, U32>) -> U32:
  U32.mul(b2u(U32.is_eq(typ, HTTP2.x_t_rst())), U32.mul(b2u(U32.is_eq(sid, CANCEL_SID())), b2u(U32.is_eq(HTTP2.x_rst.code(payload), CANCEL()))))

# Uma resposta HEADERS com :status 200.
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
  (s, score_of(acc))

def c_peer_read(fuel: Nat, ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +acc: U32) ->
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
            c_peer_read(p, 1, got2, buf, acc)
        case 1:
          (s1, g1) = got
          match g1:
            case HTTP.GotErr{code, msg}:
              IO.pure(Socket & U32, stop_at(got, acc))
            case HTTP.GotOk{+frame, +buf2}:
              match frame:
                case HTTP.Frame{+typ, +flags, +sid,+flen, +payload}:
                  +acc2 : U32 = U32.or(acc, acc_add(acc, typ, sid, payload))
                  c_peer_read(p, next_phase(is_full(acc2)), (s1, HTTP.GotOk{frame, buf2}), buf2, acc2)
        case _:
          (s9, g9) = got
          IO.pure(Socket & U32, stop_at(got, acc))

def c_peer_done(m: Socket & U32) -> IO(U32):
  (s, +score) = m
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    return score

def c_peer_go(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      c_peer_done((s, 0))
    case Done{u}:
      do IO<U32>:
        got : Socket & HTTP.Got <- HTTP2.x_read_frame(s, Nil{})
        res : Socket & U32 <- c_peer_read(FUEL(), 1, got, Nil{}, 0)
        c_peer_done(res)

# O corpo do segundo pedido, quando o reset do primeiro ja esta no fio:
# DATA com END_STREAM termina e pede a resposta.
def c_alive_sent(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      c_peer_done((s, 0))
    case Done{u}:
      do IO<U32>:
        body : List<&2, U32> = HTTP.x_str_bytes(hello())
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          HTTP2.x_send_frame(s, HTTP2.x_t_data(), HTTP2.x_f_end_stream(), ALIVE_SID(), body)
        c_peer_go(sent)

def c_alive_head(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), PORT_CONT(), "POST", "/alive", Nil{})
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), HTTP2.x_f_end_headers(), ALIVE_SID(), head)
    c_alive_sent(sent)

def c_cancel_sent(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
  (s, r) = m
  match r:
    case Fail{e}:
      c_peer_done((s, 0))
    case Done{u}:
      c_alive_head(s)

def c_peer_start(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), PORT_CONT(), "GET", "/cancel", Nil{})
    flags : U32 = (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32)
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), flags, CANCEL_SID(), head)
    c_cancel_sent(sent)

def c_peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      c_peer_start(sock)

def c_peer(+port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    c_peer_conn(conn)

# --- os servidores: cancela o corpo / continua sem corpo ---

def h(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  match ev:
    case HTTP.SrvReqHead{slot, head}:
      HTTP.Continue{}
    case HTTP.SrvReqData{slot, chunk, fin}:
      HTTP.Cancel{}

# Continue na cabeca, RespondEarly no corpo: o handler nunca quer
# um corpo que nao pode obter.
def c_h_head(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  HTTP.Continue{}

def c_h_data(chunk: List<&2, U32>, fin: Bool) -> HTTP.SrvOut:
  HTTP.RespondEarly{HTTP.Response{200, Nil{}, chunk}}

def c_h(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  match ev:
    case HTTP.SrvReqHead{slot, head}:
      c_h_head(ev)
    case HTTP.SrvReqData{slot, +chunk, fin}:
      c_h_data(chunk, fin)

def server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.once(~h, l, CERT(), KEY())
    return "up"

def c_server(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.concurrent(~c_h, l, CERT(), KEY())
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

def run_rst(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +score : U32 <- peer(port)
    IO.pure(U32, score)

def c_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, c_server(l))
    +score : U32 <- c_peer(port)
    IO.pure(U32, score)

def run_all(b1: Listener & U32, b2: Listener & U32) -> IO(U32):
  do IO<U32>:
    +s1 : U32 <- run_rst(b1)
    +s2 : U32 <- c_run(b2)
    +total : U32 = (s1 + s2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, PORT_RST())
    b2 : Listener & U32 <- listen_any(32n, PORT_CONT())
    run_all(b1, b2)

#|7
