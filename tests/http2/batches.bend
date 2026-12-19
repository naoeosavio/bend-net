# io (batches): lotes grandes na mesma entrada (conn_insecure + req.block + server.concurrent).
# Cenario 1 (flow_batch): corpo de 2 MiB em dois lotes cheios; o par le os
# DATA, devolve o credito e checa cabeca, limite, ordem, total e fim. Vale 5.
# Cenario 2 (pq_batch): o servidor tamponado responde depois do lote; quatro
# conexoes (lote cheio, janela zero, cancela e abre, credito de 1 octeto). Vale 4.
# Dourado total: 5 + 4 = 9.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT_FLOW() -> U32:
  18797

def PORT_PQ() -> U32:
  18974

def HOST() -> String:
  "127.0.0.1"

def CERT() -> String:
  "tests/io/tls_test_cert.pem"

def KEY() -> String:
  "tests/io/tls_test_key.pem"

# Bytes da resposta: dois lotes cheios.
def BODY() -> U32:
  2097152

# Bits de acc, um por checagem.
def ACC_HEAD() -> U32:
  1

def ACC_CAP() -> U32:
  2

def ACC_ORDER() -> U32:
  4

def ACC_TOTAL() -> U32:
  8

def ACC_END() -> U32:
  16

# O teto de x_max_streams, e o sid que ele recusa.
def CAP() -> Nat:
  128n

def REFUSED_SID() -> U32:
  257

# O sid que a terceira conexao cancela, e o que ela responde.
def CANCEL_SID() -> U32:
  1

def LIVE_SID() -> U32:
  3

# REFUSED_STREAM, o codigo da recusa.
def REFUSED() -> U32:
  7

# CANCEL, o codigo do reset do par.
def CANCEL() -> U32:
  8

# A janela inicial que a terceira conexao abre no fim.
def WIN_OPEN() -> U32:
  65535

# Quadros que o par le antes de desistir.
def FUEL() -> Nat:
  256n

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def bit_ok(+acc: U32, +bit: U32) -> Bool:
  U32.is_eq(U32.and(acc, bit), bit)

def weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0

def sock_of(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

def sock_of_got(m: Socket & HTTP.Got) -> Socket:
  (s, g) = m
  s

# O corpo da resposta: byte j guarda j mod 256, entao um byte perdido ou
# movido muda a checagem de ordem.
@unsafe
def body_go(+n: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0:
      acc
    case _:
      body_go((n - 1 : U32), U32.and((n - 1 : U32), 255) <> acc)

def big_body() -> List<&2, U32>:
  body_go(BODY(), Nil{})

# Os bytes da carga no indice atual: byte j guarda j mod 256.
def bytes_go(+pay: List<&2, U32>, +i: U32) -> Bool:
  match pay:
    case Nil{}:
      True{}
    case +h <> t:
      Bool.and(U32.is_eq(h, U32.and(i, 255)), bytes_go(t, (i + 1 : U32)))

def is_end(+typ: U32, +flags: U32) -> Bool:
  Bool.and(U32.is_eq(typ, 0), U32.is_eq(U32.and(flags, HTTP2.x_f_end_stream()), HTTP2.x_f_end_stream()))

# Os bits que um quadro prova: teto do bloco, ordem e fim do stream vazio.
def data_bits(+flags: U32, +pay: List<&2, U32>, +total: U32) -> U32:
  +len : U32 = HTTP.x_len32(pay)
  +cap : Bool = U32.is_le(len, HTTP2.x_max_send())
  +ord : Bool = bytes_go(pay, total)
  +end : Bool = Bool.and(is_end(0, flags), U32.is_eq(len, 0))
  U32.or(weigh(cap, ACC_CAP()), U32.or(weigh(ord, ACC_ORDER()), weigh(end, ACC_END())))

def acc_of(+acc: U32, +typ: U32, +flags: U32, +pay: List<&2, U32>, +total: U32) -> U32:
  match typ:
    case 0:
      U32.or(acc, data_bits(flags, pay, total))
    case 1:
      U32.or(acc, ACC_HEAD())
    case _:
      acc

# Os bytes que um quadro soma: a carga DATA, nada mais.
def total_of(+total: U32, +typ: U32, +pay: List<&2, U32>) -> U32:
  match typ:
    case 0:
      (total + HTTP.x_len32(pay) : U32)
    case _:
      total

# Devolve o credito de um quadro DATA, para o emissor nao parar.
def peer_grant(s: Socket, +sid: U32, +len: U32) -> IO(Socket):
  do IO<Socket>:
    w1 : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(s, HTTP2.x_t_wu(), 0, 0, HTTP.x_be32(len))
    w2 : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock_of(w1), HTTP2.x_t_wu(), 0, sid, HTTP.x_be32(len))
    IO.pure(Socket, sock_of(w2))

def next_ph(done: Bool) -> U32:
  match done:
    case True{}:
      2
    case False{}:
      0

def peer_stop(s: Socket, +total: U32, +acc: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    +bits : U32 = U32.add(b2u(bit_ok(acc, ACC_HEAD())), U32.add(b2u(bit_ok(acc, ACC_CAP())), U32.add(b2u(bit_ok(acc, ACC_ORDER())), b2u(bit_ok(acc, ACC_END())))))
    +fin : U32 = b2u(U32.is_eq(total, BODY()))
    IO.pure(U32, U32.add(bits, fin))

# O laco de leitura: pontua um quadro, devolve o credito, para no END_STREAM.
@unsafe
def peer_read(ph: U32, got: Socket & HTTP.Got, +buf: List<&2, U32>, +total: U32, +acc: U32) -> IO(U32):
  match ph:
    case 0:
      (s0, g0) = got
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s0, buf)
        peer_read(1, got2, buf, total, acc)
    case 1:
      (+s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          peer_stop(s1, total, acc)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
              match typ:
                case 0:
                  do IO<U32>:
                    s2 : Socket <- peer_grant(s1, sid, HTTP.x_len32(payload))
                    +bits : U32 = acc_of(acc, typ, flags, payload, total)
                    +t2 : U32 = total_of(total, typ, payload)
                    peer_read(next_ph(is_end(typ, flags)), (s2, HTTP.GotOk{frame, buf2}), buf2, t2, bits)
                case _:
                  do IO<U32>:
                    +bits : U32 = acc_of(acc, typ, flags, payload, total)
                    peer_read(0, (s1, HTTP.GotOk{frame, buf2}), buf2, total, bits)
    case _:
      (s9, g9) = got
      peer_stop(s9, total, acc)

def peer_go(sock: Socket) -> IO(U32):
  do IO<U32>:
    head : List<&2, U32> = HTTP2.client.req.block(HOST(), PORT_FLOW(), "GET", "/big", Nil{})
    +flags : U32 = (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32)
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- HTTP2.x_send_frame(sock, HTTP2.x_t_headers(), flags, 1, head)
    peer_read(0, (sock_of(sent), HTTP.GotErr{0, "next"}), Nil{}, 0, 0)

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

# --- o lado pq: um pedido completo, quadros e vereditos ---

# Um pedido completo: HEADERS com END_HEADERS e END_STREAM.
def head_frame(+sid: U32) -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_headers(), (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32), sid,
    HTTP2.client.req.block(HOST(), PORT_PQ(), "GET", "/pq", Nil{}))

def settings_frame(+v: U32) -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_settings(), 0, 0, List.append(&2, U32, HTTP2.x_be16(4), HTTP.x_be32(v)))

def rst_frame(+sid: U32) -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_rst(), 0, sid, HTTP.x_be32(CANCEL()))

def wu_frame(+sid: U32, +inc: U32) -> List<&2, U32>:
  HTTP2.x_frame_write(HTTP2.x_t_wu(), 0, sid, HTTP.x_be32(inc))

# Os bytes do lote: um HEADERS por stream, sids 1, 3, ... REFUSED_SID. A
# caminhada comeca no ultimo sid e prefixa, entao o lote le ascendente.
def batch_go(n: Nat, +sid: U32, +acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      batch_go(p, (sid - 2 : U32), List.append(&2, U32, head_frame(sid), acc))

def batch() -> List<&2, U32>:
  batch_go(Nat.add(CAP(), 1n), REFUSED_SID(), Nil{})

def send_bytes(s: Socket, +bs: List<&2, U32>) -> IO(Socket):
  do IO<Socket>:
    w : Socket & Result<&1, &1, U32 & String, Unit> <- TLS.tls_send_bytes(s, bs)
    IO.pure(Socket, sock_of(w))

def close_score(s: Socket, +n: U32) -> IO(U32):
  do IO<U32>:
    x : Unit <- TLS.tls_close(s)
    IO.pure(U32, n)

def close_got(got: Socket & HTTP.Got, +n: U32) -> IO(U32):
  (s, g) = got
  close_score(s, n)

# O veredito de um quadro num lote: 1 a recusa do REFUSED_SID, 2 uma
# resposta de qualquer stream, 0 outro quadro.
def batch_verdict(+typ: U32, +sid: U32, +payload: List<&2, U32>) -> U32:
  +rst : U32 = HTTP2.x_pick(Bool.and(U32.is_eq(typ, HTTP2.x_t_rst()), U32.is_eq(sid, REFUSED_SID())), HTTP2.x_pick(U32.is_eq(HTTP2.x_rst.code(payload), REFUSED()), 1, 0), 0)
  +heads : U32 = HTTP2.x_pick(U32.is_eq(typ, HTTP2.x_t_headers()), 2, 0)
  U32.max(rst, heads)

# Uma caminhada de quadro: fase 0 le, fase 1 despacha, fase 2 age no
# veredito. @unsafe: o ping-pong nao encolhe estrutural, e FUEL limita.
@unsafe
def batch_walk(ph: U32, fuel: Nat, got: Socket & HTTP.Got, +verdict: U32, +buf: List<&2, U32>) -> IO(U32):
  match ph fuel:
    case 0 0n:
      close_got(got, 0)
    case 0 _:
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(HTTP2.httpx.got_sock(got), buf)
        batch_walk(1, Nat.sub(fuel, 1n), got2, 0, buf)
    case 1 _:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          close_score(s1, 0)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
              batch_walk(2, fuel, (s1, HTTP.GotOk{frame, buf2}), batch_verdict(typ, sid, payload), buf2)
    case _ _:
      match verdict:
        case 1:
          close_got(got, 1)
        case 2:
          close_got(got, 0)
        case _:
          batch_walk(0, fuel, got, 0, buf)

# O veredito de um quadro numa conexao posterior: 1 o quadro que o teste
# espera, 2 o que falha, 0 outro. Estagio 2 e o cancelado: HEADERS no
# LIVE_SID responde, em CANCEL_SID falha. Estagio 3 e a janela aberta.
def pq_verdict(stage: U32, +typ: U32, +sid: U32) -> U32:
  match stage:
    case 2:
      +heads : U32 = HTTP2.x_pick(U32.is_eq(typ, HTTP2.x_t_headers()), 1, 0)
      HTTP2.x_pick(U32.is_eq(sid, LIVE_SID()), heads, HTTP2.x_pick(U32.is_eq(sid, CANCEL_SID()), U32.mul(heads, 2), 0))
    case _:
      HTTP2.x_pick(Bool.and(U32.is_eq(typ, HTTP2.x_t_data()), U32.is_eq(sid, CANCEL_SID())), 1, 0)

# A mesma caminhada numa conexao posterior. 1 o quadro que o estagio
# espera, 2 o que falha, 0 outro quadro.
@unsafe
def frame_walk(ph: U32, fuel: Nat, got: Socket & HTTP.Got, +stage: U32, +verdict: U32, +buf: List<&2, U32>) -> IO(U32):
  match ph fuel:
    case 0 0n:
      close_got(got, 0)
    case 0 _:
      do IO<U32>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(HTTP2.httpx.got_sock(got), buf)
        frame_walk(1, Nat.sub(fuel, 1n), got2, stage, 0, buf)
    case 1 _:
      (s1, g1) = got
      match g1:
        case HTTP.GotErr{code, msg}:
          close_score(s1, 0)
        case HTTP.GotOk{+frame, +buf2}:
          match frame:
            case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
              frame_walk(2, fuel, (s1, HTTP.GotOk{frame, buf2}), stage, pq_verdict(stage, typ, sid), buf2)
    case _ _:
      match verdict:
        case 1:
          close_got(got, 1)
        case 2:
          close_got(got, 0)
        case _:
          frame_walk(0, fuel, got, stage, 0, buf)

# Conexao 1: o lote todo numa escrita, na janela padrao.
def conn_batch(s: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_bytes(s, batch())
    batch_walk(0, FUEL(), (s1, HTTP.GotErr{0, "next"}), 0, Nil{})

# Conexao 2: o mesmo lote apos janela inicial zero, sem resposta no fio.
def conn_zero(s: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_bytes(s, List.append(&2, U32, settings_frame(0), batch()))
    batch_walk(0, FUEL(), (s1, HTTP.GotErr{0, "next"}), 0, Nil{})

# Conexao 3: janela zero, um stream cancelado, a janela reabre e um stream
# vivo, tudo numa escrita.
def conn_cancel(s: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_bytes(s, List.append(&2, U32, settings_frame(0), List.append(&2, U32, head_frame(CANCEL_SID()), List.append(&2, U32, rst_frame(CANCEL_SID()), List.append(&2, U32, settings_frame(WIN_OPEN()), head_frame(LIVE_SID()))))))
    frame_walk(0, FUEL(), (s1, HTTP.GotErr{0, "next"}), 2, 0, Nil{})

# Conexao 4: janela zero, um pedido, e um octeto de credito no stream. A
# resposta espera na fila e a concessao acorda.
def conn_wu(s: Socket) -> IO(U32):
  do IO<U32>:
    s1 : Socket <- send_bytes(s, List.append(&2, U32, settings_frame(0), List.append(&2, U32, head_frame(CANCEL_SID()), wu_frame(CANCEL_SID(), 1))))
    frame_walk(0, FUEL(), (s1, HTTP.GotErr{0, "next"}), 3, 0, Nil{})

# O estagio de uma conexao par: 0 o lote, 1 a janela zero, 2 o cancelado.
def p_peer_conn(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +stage: U32) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{value}:
      (sock, st) = value
      match stage:
        case 0:
          conn_batch(sock)
        case 1:
          conn_zero(sock)
        case 2:
          conn_cancel(sock)
        case _:
          conn_wu(sock)

def p_peer_go(+port: U32) -> IO(U32):
  do IO<U32>:
    c1 : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    +a : U32 <- p_peer_conn(c1, 0)
    c2 : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    +b2 : U32 <- p_peer_conn(c2, 1)
    c3 : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    +c3s : U32 <- p_peer_conn(c3, 2)
    c4 : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
    +c4s : U32 <- p_peer_conn(c4, 3)
    +score : U32 = U32.add(a, U32.add(b2, U32.add(c3s, c4s)))
    IO.pure(U32, score)

# --- os servidores: uma resposta tamponada de BODY bytes ---

def big(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, big_body()})

def server_side(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~big, l, CERT(), KEY())
    return "up"

# A resposta leva corpo de dois octetos. A quarta conexao precisa do corpo:
# um octeto de credito acorda um DATA, e a caminhada espera por ele.
def p_echo(req: HTTP.Request) -> IO(HTTP.Response):
  IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, [104, 105]})

def p_server(l: Listener) -> IO(String):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~p_echo, l, CERT(), KEY())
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

def run_flow(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +score : U32 <- peer(port)
    IO.pure(U32, score)

def p_run(b: Listener & U32) -> IO(U32):
  (l, +port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, p_server(l))
    +score : U32 <- p_peer_go(port)
    IO.pure(U32, score)

def run_all(b1: Listener & U32, b2: Listener & U32) -> IO(U32):
  do IO<U32>:
    +s1 : U32 <- run_flow(b1)
    +s2 : U32 <- p_run(b2)
    +total : U32 = (s1 + s2 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, PORT_FLOW())
    b2 : Listener & U32 <- listen_any(32n, PORT_PQ())
    run_all(b1, b2)

#|9
