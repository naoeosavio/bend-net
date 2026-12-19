# io (server_stream_inc): o handler incremental da lane stream H1.
# O handler vê um chunk por vez, sem acumular o corpo completo.
# Caso 1: leitura parcial responde 202 antes do fim do corpo.
# Caso 2: cancelamento fecha a conexão sem resposta.
# Caso 3: o fim do corpo chunked responde 200 com "done".
# Golden 3.
import Base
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

# Responde 202 na primeira leitura parcial do corpo.
def h_partial(ev: HTTP1.H1SrvEv) -> HTTP1.H1SrvOut:
  match ev:
    case HTTP1.H1ReqHead{head}:
      HTTP1.H1Continue{Nil{}}
    case HTTP1.H1ReqData{+head, +buf, len, packed, fin, +rev}:
      match fin:
        case False{}:
          HTTP1.H1Respond{HTTP1.resp(202, Nil{}, HTTP.x_str_bytes("part"))}
        case True{}:
          HTTP1.H1Respond{HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("full"))}

# Guarda nenhum byte e responde 200 no fim do corpo.
def h_end(ev: HTTP1.H1SrvEv) -> HTTP1.H1SrvOut:
  match ev:
    case HTTP1.H1ReqHead{head}:
      HTTP1.H1Continue{Nil{}}
    case HTTP1.H1ReqData{+head, +buf, len, packed, fin, +rev}:
      match fin:
        case False{}:
          HTTP1.H1Continue{Nil{}}
        case True{}:
          HTTP1.H1Respond{HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("done"))}

# Cancela o pedido no primeiro chunk do corpo.
def h_cancel(ev: HTTP1.H1SrvEv) -> HTTP1.H1SrvOut:
  match ev:
    case HTTP1.H1ReqHead{head}:
      HTTP1.H1Continue{Nil{}}
    case HTTP1.H1ReqData{+head, +buf, len, packed, fin, +rev}:
      HTTP1.H1Cancel{}

# Testa o status 202 e o corpo "part" da leitura parcial.
def has_part(r: Result<&1, &1, U32 & String, String>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+raw}:
      U32.mul(b2u(String.contains(raw, "HTTP/1.1 202")),
        b2u(String.contains(raw, "part")))

# Testa o status 200 e o corpo "done" do fim do corpo.
def has_done(r: Result<&1, &1, U32 & String, String>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+raw}:
      U32.mul(b2u(String.contains(raw, "HTTP/1.1 200")),
        b2u(String.contains(raw, "done")))

# Testa o fechamento sem bytes no cancelamento.
def has_eof(r: Result<&1, &1, U32 & String, String>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+raw}:
      b2u(String.is_empty(raw))

# Fecha o socket e pontua a leitura.
def close_score(~score: Result<&1, &1, U32 & String, String> -> U32,
                got: Socket & Result<&1, &1, U32 & String, String>) ->
  IO(U32):
  (s, r) = got
  do IO<U32>:
    x : Unit <- Socket.close(s)
    IO.pure(U32, score(r))

# Lê uma resposta, fecha o socket e pontua.
def read_score(~score: Result<&1, &1, U32 & String, String> -> U32,
               sock: Socket) -> IO(U32):
  do IO<U32>:
    got : Socket & Result<&1, &1, U32 & String, String> <-
      TCP.recv(sock, 16384)
    close_score(~score, got)

# Trata a falha de um send e chama next com o socket.
def sent_next(~next: Socket -> IO(U32),
              sent: Socket & Result<&1, &1, U32 & String, Unit>) ->
  IO(U32):
  match sent:
    case (s, r):
      match r:
        case Fail{e}:
          do IO<U32>:
            x : Unit <- Socket.close(s)
            IO.pure(U32, 0)
        case Done{u}:
          next(s)

# Trata a falha de um connect e chama next com o socket.
def conn_next(~next: Socket -> IO(U32),
              conn: Result<&1, &1, U32 & String, Socket>) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{sock}:
      next(sock)

# Envia um pedaço e devolve o socket com o resultado.
def send_part(sock: Socket, +text: String) ->
  IO(Socket & Result<&1, &1, U32 & String, Unit>):
  TCP.send(sock, text)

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

# Cabeçalho do corpo chunked dos casos parcial e de fim.
def head_chunked() -> String:
  "POST /inc HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"

# Pedido do caso de cancelamento.
def req_cancel() -> String:
  "POST /inc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"

# Lê a resposta parcial.
def partial_read(sock: Socket) -> IO(U32):
  read_score(~has_part, sock)

# Envia o primeiro chunk do caso parcial.
def partial_send2(sock: Socket) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      send_part(sock, "6\r\nhello \r\n")
    sent_next(~partial_read, sent)

# Espera e envia o corpo parcial.
def partial_wait(sock: Socket) -> IO(U32):
  do IO<U32>:
    w : Unit <- IO.sleep(50)
    partial_send2(sock)

# Envia o cabeçalho do caso parcial.
def partial_head(sock: Socket) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      send_part(sock, head_chunked())
    sent_next(~partial_wait, sent)

# Roda o caso de leitura parcial.
def partial_case(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <-
      TCP.connect("127.0.0.1", port)
    conn_next(~partial_head, conn)

# Lê a resposta final do corpo chunked.
def end_read(sock: Socket) -> IO(U32):
  read_score(~has_done, sock)

# Envia o termino do corpo chunked.
def end_send2(sock: Socket) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      send_part(sock, "6\r\n world\r\n0\r\n\r\n")
    sent_next(~end_read, sent)

# Espera e envia o termino.
def end_wait(sock: Socket) -> IO(U32):
  do IO<U32>:
    w : Unit <- IO.sleep(50)
    end_send2(sock)

# Envia o primeiro chunk do caso de fim.
def end_send1(sock: Socket) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      send_part(sock, "5\r\nhello\r\n")
    sent_next(~end_wait, sent)

# Envia o cabeçalho do caso de fim.
def end_head(sock: Socket) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      send_part(sock, head_chunked())
    sent_next(~end_send1, sent)

# Roda o caso de fim do corpo.
def end_case(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <-
      TCP.connect("127.0.0.1", port)
    conn_next(~end_head, conn)

# Lê o fechamento do caso de cancelamento.
def cancel_read(sock: Socket) -> IO(U32):
  read_score(~has_eof, sock)

# Envia o pedido do caso de cancelamento.
def cancel_send(sock: Socket) -> IO(U32):
  do IO<U32>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <-
      send_part(sock, req_cancel())
    sent_next(~cancel_read, sent)

# Roda o caso de cancelamento.
def cancel_case(port: U32) -> IO(U32):
  do IO<U32>:
    conn : Result<&1, &1, U32 & String, Socket> <-
      TCP.connect("127.0.0.1", port)
    conn_next(~cancel_send, conn)

# Roda os três casos da lane stream incremental.
def wire_go(b1: Listener & U32, b2: Listener & U32,
            b3: Listener & U32) -> IO(U32):
  (l1, p1) = b1
  (l2, p2) = b2
  (l3, p3) = b3
  do IO<U32>:
    c1 : Chan(Unit) <- IO.fork(Unit,
      HTTP1.server.stream.once(~h_partial, l1, False{}))
    s1 : U32 <- partial_case(p1)
    c2 : Chan(Unit) <- IO.fork(Unit,
      HTTP1.server.stream.once(~h_cancel, l2, False{}))
    s2 : U32 <- cancel_case(p2)
    c3 : Chan(Unit) <- IO.fork(Unit,
      HTTP1.server.stream.once(~h_end, l3, False{}))
    s3 : U32 <- end_case(p3)
    +total : U32 = (s1 + s2 + s3 : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(8n, 20830)
    b2 : Listener & U32 <- listen_any(8n, 20831)
    b3 : Listener & U32 <- listen_any(8n, 20832)
    wire_go(b1, b2, b3)

#|3
