# io (server_body): o servidor H1 com buffer entrega o corpo como Body.
# O handler que ignora o corpo não achata a rope. O handler que lê o
# corpo chama body_bytes. Os acessores respondem tamanho, bytes e texto.
# Golden 8.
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

# Conta as folhas da rope com recursão simples.
def leaf_count(xs: List<&2, HTTP.Bytes>) -> U32:
  match xs:
    case Nil{}:
      0
    case _ <> t:
      (leaf_count(t) + 1 : U32)

# Cria uma rope de duas folhas que forma "hello".
def sample_body() -> HTTP.Body:
  HTTP.body_rope(
    HTTP.x_rope_of([HTTP.x_str_bytes("lo"), HTTP.x_str_bytes("hel")]), 5)


# Cria um corpo de quatro chunks distintos que forma "aabbccdd".
def frames_body() -> HTTP.Body:
  HTTP.body_rope(
    HTTP.x_rope_of([
      HTTP.x_str_bytes("dd"), HTTP.x_str_bytes("cc"),
      HTTP.x_str_bytes("bb"), HTTP.x_str_bytes("aa")]), 8)

# Coleta as folhas do corpo na ordem lida.
def frame_collect(fuel: Nat, res: Maybe<&2, HTTP.Bytes> & HTTP.Body,
  acc: List<&2, HTTP.Bytes>) -> List<&2, HTTP.Bytes>:
  match fuel:
    case 0n:
      acc
    case 1n+f:
      match res:
        case (m, rest):
          match m:
            case Some{+b}:
              frame_collect(f, HTTP.body_frame(rest), b <> acc)
            case None{}:
              acc

# Coleta o len restante depois de cada leitura.
def frame_left(fuel: Nat, res: Maybe<&2, HTTP.Bytes> & HTTP.Body,
  acc: List<&2, U32>) -> List<&2, U32>:
  match fuel:
    case 0n:
      acc
    case 1n+f:
      match res:
        case (m, +rest):
          match m:
            case Some{_b}:
              +l : U32 = HTTP.body_len(rest)
              frame_left(f, HTTP.body_frame(rest), l <> acc)
            case None{}:
              +l : U32 = HTTP.body_len(rest)
              l <> acc

# Compara duas listas de U32.
def u32s_eq(+xs: List<&2, U32>, +ys: List<&2, U32>) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          True{}
        case _ <> _:
          False{}
    case +h <> t:
      match ys:
        case +q <> r:
          Bool.and(U32.is_eq(h, q), u32s_eq(t, r))
        case Nil{}:
          False{}

# Verifica a ordem dos chunks e o len restante em cada leitura.
def frames_score() -> U32:
  +leaves = frame_collect(4n, HTTP.body_frame(frames_body()), Nil{})
  +whole = HTTP.x_rope_cat(leaves)
  +ok_whole = U32.is_eq(
    HTTP.x_eq(whole, HTTP.x_str_bytes("aabbccdd")), 1)
  +lefts = frame_left(5n, HTTP.body_frame(frames_body()), Nil{})
  +want : List<&2, U32> = [6, 4, 2, 0, 0]
  +ok_left = b2u(u32s_eq(List.reverse(&2, U32, lefts), want))
  (b2u(ok_whole) + ok_left : U32)

# Verifica os três acessores de Body.
def accessor_score() -> U32:
  +b = sample_body()
  +ok_len = U32.is_eq(HTTP.body_len(b), 5)
  +ok_bytes = U32.is_eq(
    HTTP.x_eq(HTTP.body_bytes(b), HTTP.x_str_bytes("hello")), 1)
  +ok_text = String.eq(HTTP.body_text(b), "hello")
  (b2u(ok_len) + b2u(ok_bytes) + b2u(ok_text) : U32)

# Lê os campos da visão sem chamar body_bytes.
def handoff_h(req: HTTP.Request) -> HTTP1.H1Resp:
  match req:
    case HTTP.Request{method, path, headers, body}:
      match body:
        case HTTP.Body{rope, len}:
          +ok = Bool.and(
            U32.is_eq(len, 5), U32.is_eq(leaf_count(rope), 2))
          HTTP1.resp(Bool.pick(U32, ok, 200, 500), Nil{}, Nil{})

# Verifica que req_http mantém a rope de duas folhas sem achatar.
def handoff_score() -> U32:
  +rope = HTTP.x_rope_of(
    [HTTP.x_str_bytes("lo"), HTTP.x_str_bytes("hel")])
  +req : HTTP1.H1Req = HTTP1.H1Req{"POST", "/body", Nil{}, HTTP.body_rope(rope, 5)}
  +resp = HTTP1.x_h1.req_http(~handoff_h, req)
  b2u(U32.is_eq(HTTP1.x_h1.resp_status(resp), 200))

# Responde 200 sem chamar body_bytes.
def ignore_h(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, Nil{})

# Lê os bytes do corpo e responde com eles.
def read_h(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, path, headers, body}:
      HTTP1.resp(200, Nil{}, HTTP.body_bytes(body))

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

# Envia um POST com corpo de cinco bytes pelo cliente H1.
def post(port: U32) ->
  IO(Result<&1, &1, U32 & String, HTTP1.H1Resp>):
  +bs = HTTP.x_str_bytes("hello")
  HTTP1.client.once("127.0.0.1", port,
    HTTP1.H1Req{"POST", "/body", Nil{}, HTTP.body_flat(bs)})

# Pontua uma resposta que só precisa do status.
def status_score(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      b2u(U32.is_eq(HTTP1.x_h1.resp_status(resp), 200))

# Pontua um corpo de resposta ecoado.
def echo_score(r: Result<&1, &1, U32 & String, HTTP1.H1Resp>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      +got = HTTP1.x_h1.resp_flat(resp)
      +ok = U32.is_eq(HTTP.x_eq(got, HTTP.x_str_bytes("hello")), 1)
      b2u(ok)

# Roda os casos de fio que ignoram e que leem o corpo.
def wire_go(b1: Listener & U32, b2: Listener & U32) -> IO(U32):
  (l1, p1) = b1
  (l2, p2) = b2
  do IO<U32>:
    c1 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once(~ignore_h, l1))
    r1 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post(p1)
    c2 : Chan(Unit) <- IO.fork(Unit, HTTP1.server.once(~read_h, l2))
    r2 : Result<&1, &1, U32 & String, HTTP1.H1Resp> <- post(p2)
    +total : U32 = (accessor_score() + handoff_score()
      + frames_score() + status_score(r1) + echo_score(r2) : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    b1 : Listener & U32 <- listen_any(32n, 20820)
    b2 : Listener & U32 <- listen_any(32n, 20821)
    wire_go(b1, b2)

#|8
