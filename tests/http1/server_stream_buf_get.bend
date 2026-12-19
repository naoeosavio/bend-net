# io (server_stream_buf_get): casos do endpoint buffered com buffer
# nativo. Cobre GET sem corpo, HEAD sem corpo, keep-alive em duas
# requisições, erro chunked 400 e corpo acima do teto 413. Golden 13.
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

# Soma um Bool convertido ao placar.
def add_bool(+score: U32, +b: Bool) -> U32:
  (score + b2u(b) : U32)

# Soma duas contagens.
def add_u32(+a: U32, +b: U32) -> U32:
  (a + b : U32)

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

# Responde com corpo fixo para o caso HEAD.
def head_buf(head: HTTP.ReqHead, b: Socket, total: U32) ->
  IO(Socket & HTTP1.H1Resp):
  IO.pure(Socket & HTTP1.H1Resp,
    (b, HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("hello"))))

# Tenta o próximo porto depois de uma falha de escuta.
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

# Pontua a resposta do caso GET.
def test_200(+raw: String) -> U32:
  b2u(String.contains(raw, "HTTP/1.1 200"))

# Pontua a resposta do caso HEAD.
def test_head(+raw: String) -> U32:
  +ok_status = b2u(String.contains(raw, "HTTP/1.1 200"))
  +ok_len = b2u(String.contains(raw, "Content-Length: 5"))
  +ok_empty = b2u(Bool.not(String.contains(raw, "hello")))
  (ok_status + ok_len + ok_empty : U32)

# Pontua a resposta do erro chunked.
def test_400(+raw: String) -> U32:
  b2u(String.contains(raw, "HTTP/1.1 400"))

# Pontua a resposta do corpo acima do teto.
def test_413(+raw: String) -> U32:
  b2u(String.contains(raw, "HTTP/1.1 413"))

# Fecha o socket e pontua a resposta.
def raw_got(~score: @+x:String -> U32,
            got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(U32):
  (s, r) = got
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{+part}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        w : Unit <- IO.sleep(100)
        live : U32 <- BUF.buf_live()
        IO.pure(U32, add_bool(score(HTTP.x_utf8_decode(part)),
          U32.is_eq(live, 0)))

# Trata o envio do pedido bruto.
def raw_sent(~score: @+x:String -> U32,
             sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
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
        raw_got(~score, got)

# Trata o connect do pedido bruto.
def raw_conn(~score: @+x:String -> U32,
             conn: Result<&1, &1, U32 & String, Socket>,
             +req: String) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          TCP.send(sock, req)
        raw_sent(~score, sent)

# Roda o caso bruto depois da escuta.
def raw_go(~H: HTTP.ReqHead -> Socket -> U32 -> IO(Socket & HTTP1.H1Resp),
           ~score: @+x:String -> U32, +req: String, b: Listener & U32) -> IO(U32):
  match b:
    case (l, p):
      do IO<U32>:
        c : Chan(Unit) <- IO.fork(Unit,
          HTTP1.server.stream.buf_once(~H, l, False{}))
        conn : Result<&1, &1, U32 & String, Socket> <-
          TCP.connect("127.0.0.1", p)
        raw_conn(~score, conn, req)

# Roda um caso bruto em uma porta e um servidor.
def raw_case(~H: HTTP.ReqHead -> Socket -> U32 -> IO(Socket & HTTP1.H1Resp),
             ~score: @+x:String -> U32,
             port: U32, +req: String) -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(16n, port)
    raw_go(~H, ~score, req, b)

# Pedido GET sem corpo.
def req_get() -> String:
  "GET /get HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"

# Pedido HEAD sem corpo.
def req_head() -> String:
  "HEAD /head HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"

# Pedido chunked inválido.
def req_bad() -> String:
  "POST /bad HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++
  "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\nAB"

# Pedido com Content-Length acima do teto.
def req_over() -> String:
  "POST /over HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++
  "Content-Length: 134217729\r\nConnection: close\r\n\r\n"

# Lê a segunda resposta do keep-alive.
def keep_got2(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>,
              +score: U32) -> IO(U32):
  (s, r) = got
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{+part}:
      +ok : U32 = b2u(String.contains(HTTP.x_utf8_decode(part), "HTTP/1.1 200"))
      do IO<U32>:
        x : Unit <- Socket.close(s)
        w : Unit <- IO.sleep(100)
        live : U32 <- BUF.buf_live()
        IO.pure(U32, add_bool(add_u32(score, ok),
          U32.is_eq(live, 0)))

# Envia o segundo pedido do keep-alive.
def keep_sent2(sent: Socket & Result<&1, &1, U32 & String, Unit>,
               +score: U32) -> IO(U32):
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
        keep_got2(got, score)

# Lê a primeira resposta e envia o segundo pedido.
def keep_got1(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>)
  -> IO(U32):
  (s, r) = got
  match r:
    case Fail{e}:
      do IO<U32>:
        x : Unit <- Socket.close(s)
        IO.pure(U32, 0)
    case Done{+part}:
      +ok1 = b2u(String.contains(HTTP.x_utf8_decode(part), "HTTP/1.1 200"))
      do IO<U32>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          TCP.send(s, "GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        keep_sent2(sent, ok1)

# Envia o primeiro pedido do keep-alive.
def keep_sent1(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(U32):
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
        keep_got1(got)

# Trata o connect do caso keep-alive.
def keep_conn(conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      do IO<U32>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <-
          TCP.send(sock, "GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        keep_sent1(sent)

# Roda o keep-alive depois da escuta.
def keep_go(b: Listener & U32) -> IO(U32):
  match b:
    case (l, p):
      do IO<U32>:
        c : Chan(Unit) <- IO.fork(Unit,
          HTTP1.server.stream.buf_once(~echo_buf, l, False{}))
        conn : Result<&1, &1, U32 & String, Socket> <-
          TCP.connect("127.0.0.1", p)
        keep_conn(conn)

# Roda o caso keep-alive em uma porta.
def keep_case(port: U32) -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(16n, port)
    keep_go(b)

def main() -> IO(U32):
  do IO<U32>:
    +g : U32 <- raw_case(~echo_buf, ~test_200, 20900, req_get())
    +hd : U32 <- raw_case(~head_buf, ~test_head, 20901, req_head())
    +kp : U32 <- keep_case(20902)
    +bd : U32 <- raw_case(~echo_buf, ~test_400, 20903, req_bad())
    +ov : U32 <- raw_case(~echo_buf, ~test_413, 20904, req_over())
    +total : U32 = (g + hd + kp + bd + ov : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

#|13
