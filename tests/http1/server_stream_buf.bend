# io (server_stream_buf): o buffer nativo no próprio laço da stream.
# O handler B lê o buffer no fim e ecoa o corpo. Os casos usam
# Content-Length pela lane de bytes e chunked pela lane empacotada com
# envio parcial. O buffer é solto no fechamento e no erro. Golden 10.
import Base
import ../../lib/buffer.bend as BUF
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

# Converte Bool em U32.
def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# Separa o handle e os bytes lidos do buffer nativo.
def echo_got(res: Socket & List<&2, U32>) ->
  IO(Socket & HTTP1.H1Resp):
  match res:
    case (b, xs):
      IO.pure(Socket & HTTP1.H1Resp, (b, HTTP1.resp(200, Nil{}, xs)))

# Lê o corpo do buffer nativo e responde com ele.
def echo_buf(head: HTTP.ReqHead, b: Socket, total: U32) ->
  IO(Socket & HTTP1.H1Resp):
  do IO<Socket & HTTP1.H1Resp>:
    r : Socket & List<&2, U32> <- BUF.buf_read(b, 0, total)
    echo_got(r)

# Pontua a resposta do cliente e o buffer vivo.
def score_resp(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>,
               live: U32) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      +ok_status = b2u(U32.is_eq(HTTP1.x_h1.resp_status(resp), 200))
      +ok_body = b2u(U32.is_eq(
        HTTP.x_eq(HTTP1.x_h1.resp_flat(resp), HTTP.x_str_bytes("hello")), 1))
      +ok_len = b2u(U32.is_eq(HTTP1.x_h1.resp_len(resp), 5))
      +ok_live = b2u(U32.is_eq(live, 0))
      (ok_status + ok_body + ok_len + ok_live : U32)

# Pontua a resposta bruta do caso chunked e o buffer vivo.
def score_raw(+raw: String, live: U32) -> U32:
  +ok_status = b2u(String.contains(raw, "HTTP/1.1 200"))
  +ok_body = b2u(String.contains(raw, "Wikipedia"))
  +ok_len = b2u(String.contains(raw, "Content-Length: 9"))
  +ok_live = b2u(U32.is_eq(live, 0))
  +ok_one = b2u(Bool.not(
    String.contains(raw, "connection: close\r\nconnection: close")))
  (ok_status + ok_body + ok_len + ok_live + ok_one : U32)

# Tenta o porto seguinte depois de uma falha de escuta.
def listen_retry(port: U32,
                 r: Result<&1, &1, (U32 & String), Listener>,
                 rest: IO(Listener & U32)) -> IO(Listener & U32):
  match r:
    case Done{l}:
      IO.pure(Listener & U32, (l, port))
    case Fail{e}:
      rest

# Escuta no primeiro porto livre a partir de port.
def listen_any(tries: Nat, +port: U32) -> IO(Listener & U32):
  match tries:
    case 0n:
      IO.die(Listener & U32, 1, "no free tcp port")
    case 1n+t:
      rest = listen_any(t, (port + 1 : U32))
      do IO<Listener & U32>:
        r : Result<&1, &1, U32 & String, Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

# Cabeçalho do pedido chunked.
def chunk_head() -> String:
  "POST /buf HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++
  "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"

# Corpo chunked com extensão no segundo pedaço.
def chunk_body() -> String:
  "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n"

# Trata a resposta bruta do caso chunked.
def raw_recv_got(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) ->
  IO(U32):
  (s, r) = got
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{+part}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        w : Unit <- IO.sleep(30)
        live : U32 <- BUF.buf_live()
        IO.pure(U32, score_raw(HTTP.x_utf8_decode(part), live))

# Trata o envio do corpo chunked.
def raw_body_sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) ->
  IO(U32):
  (s, r) = sent
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{u}:
      do IO<U32>:
        got : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <-
          TCP.recv_bytes(s, 4096)
        raw_recv_got(got)

# Trata o envio do cabeçalho chunked.
def raw_head_sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) ->
  IO(U32):
  (s, r) = sent
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{u}:
      do IO<U32>:
        w : Unit <- IO.sleep(20)
        sent2 : Socket & Result<&1, &1, U32 & String, Unit> <-
          TCP.send(s, chunk_body())
        raw_body_sent(sent2)

# Trata o connect do caso chunked.
def raw_conn_got(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        sent1 : Socket & Result<&1, &1, U32 & String, Unit> <-
          TCP.send(sock, chunk_head())
        raw_head_sent(sent1)

# Roda o caso chunked e empacotado com envio em duas partes.
def chunk_case(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <-
      TCP.connect("127.0.0.1", port)
    raw_conn_got(conn)

# Converte o resultado do cliente em pontos com o buffer vivo.
def cl_got(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>,
           live: U32) -> IO(U32):
  IO.pure(U32, score_resp(r, live))

# Roda o caso Content-Length pela lane de bytes.
def cl_case(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, HTTP1.H1Resp> <-
      HTTP1.client.once("127.0.0.1", port,
        HTTP.Request{"POST", "/buf", Nil{}, HTTP.body_flat(HTTP.x_str_bytes("hello"))})
    w : Unit <- IO.sleep(30)
    live : U32 <- BUF.buf_live()
    cl_got(r, live)

# Cabeçalho do pedido que fecha no meio do corpo.
def abort_head() -> String:
  "POST /buf HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++
  "Content-Length: 100\r\nConnection: close\r\n\r\nhello"

# Confere que o buffer foi solto depois do fechamento do cliente.
def abort_sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) ->
  IO(U32):
  (s, r) = sent
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{u}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        w : Unit <- IO.sleep(50)
        live : U32 <- BUF.buf_live()
        IO.pure(U32, b2u(U32.is_eq(live, 0)))

# Trata o connect do caso de fechamento no meio do corpo.
def abort_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          TCP.send(sock, abort_head())
        abort_sent(sent)

# Roda o caso de fechamento no meio do corpo.
def abort_case(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <-
      TCP.connect("127.0.0.1", port)
    abort_conn(conn)

# Roda os três casos e soma os pontos.
def wire_go(b1: Listener & U32, b2: Listener & U32,
            b3: Listener & U32) -> IO(U32):
  (l1, p1) = b1
  (l2, p2) = b2
  (l3, p3) = b3
  do IO<U32>:
    c1 : Chan(Unit) <- IO.fork(Unit,
      HTTP1.server.stream.buf_once(~echo_buf, l1, False{}))
    +s1 : U32 <- cl_case(p1)
    c2 : Chan(Unit) <- IO.fork(Unit,
      HTTP1.server.stream.buf_once(~echo_buf, l2, True{}))
    +s2 : U32 <- chunk_case(p2)
    c3 : Chan(Unit) <- IO.fork(Unit,
      HTTP1.server.stream.buf_once(~echo_buf, l3, False{}))
    +s3 : U32 <- abort_case(p3)
    +total : U32 = (s1 + s2 + s3 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

# Roda o teste de fio do buffer nativo no laço da stream.
def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(8n, 20870)
    b2 : Listener & U32 <- listen_any(8n, 20871)
    b3 : Listener & U32 <- listen_any(8n, 20872)
    wire_go(b1, b2, b3)

#|10
