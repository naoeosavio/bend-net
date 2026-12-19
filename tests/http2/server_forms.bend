# Formas do servidor H2: buffered + stream + data_slots puro.
# Tres cenarios em sequencia, um harness so.
# - Buffered (server.on/once/concurrent): 2 conexoes x 2 pedidos em ordem,
#   1 conexao x 2 pedidos, 2 pedidos em voo. Cada ponto e um 200 que ecoa "hi".
# - Stream (server.stream.on/once/concurrent): mesmo trafego, handler de
#   eventos que responde 200 no dado. A ordem e por conexao.
# - Puro (data_slots): a forma buffered guarda o corpo e conta bytes, a forma
#   stream guarda so o head. Dois pontos por forma.
# Golden 20 = 8 do buffered + 8 do stream + 4 do puro.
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

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def hi_bytes() -> List<&2, U32>:
  HTTP.x_str_bytes("hi")

def echo_req() -> HTTP.Request:
  HTTP.Request{"POST", "/echo", Nil{}, HTTP.body_flat(hi_bytes())}

# O handler buffered: o pedido inteiro entra, a resposta inteira sai.
def echo(req: HTTP.Request) -> IO(HTTP.Response):
  match req:
    case HTTP.Request{method, path, headers, body_b}:
      +body = HTTP.body_bytes(body_b)
      IO.pure(HTTP.Response, HTTP.Response{200, Nil{}, body})

# O handler stream: Continue no head, ecoa 200 no dado.
def h(ev: HTTP.SrvEv) -> HTTP.SrvOut:
  match ev:
    case HTTP.SrvReqHead{slot, head}:
      HTTP.Continue{}
    case HTTP.SrvReqData{slot, +chunk, fin}:
      HTTP.RespondEarly{HTTP.Response{200, Nil{}, chunk}}

def score(r: Result<&1, &1, U32 & String, HTTP.Response>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+resp}:
      match resp:
        case HTTP.Response{+status, +headers, +body}:
          b2u(Bool.and(U32.is_eq(status, 200), U32.is_eq(HTTP.x_eq(body, hi_bytes()), 1)))

def conn_c(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +acc: U32) -> IO(U32):
  (sock, r, st) = got
  do IO<U32>:
    +a : U32 = (acc + score(r) : U32)
    x : Unit <- TLS.tls_close(sock)
    IO.pure(U32, a)

def conn_b(got: Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt, +port: U32, +acc: U32) -> IO(U32):
  (sock, r, st) = got
  do IO<U32>:
    +a : U32 = (acc + score(r) : U32)
    g2 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTP2.client.request(sock, st, HOST(), port, echo_req())
    conn_c(g2, a)

def conn_a(conn: Result<&1, &1, U32 & String, Socket & HTTP.CliSt>, +port: U32, +acc: U32) -> IO(U32):
  match conn:
    case Fail{e}:
      IO.pure(U32, acc)
    case Done{value}:
      (sock, st) = value
      do IO<U32>:
        g1 : Socket & Result<&1, &1, U32 & String, HTTP.Response> & HTTP.CliSt <- HTTP2.client.request(sock, st, HOST(), port, echo_req())
        conn_b(g1, port, acc)

def conns(n: Nat, +port: U32, +acc: U32) -> IO(U32):
  match n:
    case 0n:
      IO.pure(U32, acc)
    case 1n+t:
      do IO<U32>:
        conn : Result<&1, &1, U32 & String, Socket & HTTP.CliSt> <- HTTP2.client.conn_insecure(HOST(), port)
        a2 : U32 <- conn_a(conn, port, acc)
        conns(t, port, a2)

def w(resp: HTTP.Response) -> U32:
  match resp:
    case HTTP.Response{status, headers, body}:
      b2u(U32.is_eq(status, 200))

def conc_done(r: Result<&1, &1, U32 & String, U32>) -> IO(U32):
  match r:
    case Fail{e}:
      IO.pure(U32, 0)
    case Done{+n}:
      IO.pure(U32, n)

def client_conc(port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32> <- HTTP2.client.concurrent_insecure(~w, HOST(), port, [echo_req(), echo_req()])
    conc_done(r)

law b_server_on:
  for l: Listener
  IO(String)

def b_server_on(l):
  do IO<String>:
    x : Unit <- HTTP2.server.on(~echo, l, CERT(), KEY())
    return "up"

law b_server_once:
  for l: Listener
  IO(String)

def b_server_once(l):
  do IO<String>:
    x : Unit <- HTTP2.server.once(~echo, l, CERT(), KEY())
    return "up"

law b_server_conc:
  for l: Listener
  IO(String)

def b_server_conc(l):
  do IO<String>:
    x : Unit <- HTTP2.server.concurrent(~echo, l, CERT(), KEY())
    return "up"

law s_server_on:
  for l: Listener
  IO(String)

def s_server_on(l):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.on(~h, l, CERT(), KEY())
    return "up"

law s_server_once:
  for l: Listener
  IO(String)

def s_server_once(l):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.once(~h, l, CERT(), KEY())
    return "up"

law s_server_conc:
  for l: Listener
  IO(String)

def s_server_conc(l):
  do IO<String>:
    x : Unit <- HTTP2.server.stream.concurrent(~h, l, CERT(), KEY())
    return "up"

law listen_retry:
  for port: U32
  for r: Result<&1, &1, (U32 & String), Listener>
  for rest: IO(Listener & U32)
  IO(Listener & U32)

def listen_retry(port, r, rest):
  match r:
    case Done{l}:
      IO.pure(Listener & U32, (l, port))
    case Fail{e}:
      rest

law listen_any:
  for tries: Nat
  for +port: U32
  IO(Listener & U32)

def listen_any(tries, port):
  match tries:
    case 0n:
      IO.die(Listener & U32, 1, "no free tcp port")
    case 1n+t:
      rest = listen_any(t, (port + 1 : U32))
      do IO<Listener & U32>:
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

def CHUNK() -> List<&2, U32>:
  [1, 2, 3, 4]

def LEN() -> U32:
  4

def SID() -> U32:
  1

def slots0() -> List<&2, HTTP.St>:
  [HTTP.St{Some{HTTP.SlotReq{HTTP.ReqHead{"POST", "/x", Nil{}}}}, Nil{}, SID(), 0}]

def weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0

def body_len(slots: List<&2, HTTP.St>) -> U32:
  HTTP.x_len32(HTTP2.httpx.body_of(HTTP2.ledger.taken_st(HTTP2.ledger.take_del(slots, SID()))))

# A forma buffered: um frame guarda bytes e conta, o segundo soma ambos.
def buffered_bits() -> U32:
  +s1 : List<&2, HTTP.St> = HTTP2.server.data_slots(0, slots0(), SID(), CHUNK(), LEN())
  +s2 : List<&2, HTTP.St> = HTTP2.server.data_slots(0, s1, SID(), CHUNK(), LEN())
  +len1 : U32 = HTTP.x_len32(HTTP2.httpx.body_of(HTTP2.ledger.taken_st(HTTP2.ledger.take_del(s1, SID()))))
  +n2 : U32 = HTTP2.ledger.n_of(s2, SID())
  U32.add(weigh(U32.is_eq(len1, LEN()), 1), weigh(U32.is_eq(n2, U32.mul(2, LEN())), 1))

# A forma stream: nenhum byte e nenhuma conta chega ao slot.
def stream_bits() -> U32:
  +t1 : List<&2, HTTP.St> = HTTP2.server.data_slots(1, slots0(), SID(), CHUNK(), LEN())
  +len1 : U32 = body_len(t1)
  +n1 : U32 = HTTP2.ledger.n_of(t1, SID())
  U32.add(weigh(U32.is_eq(len1, 0), 1), weigh(U32.is_eq(n1, 0), 1))

law main_go:
  for b: Listener & U32
  for b2: Listener & U32
  for b3: Listener & U32
  for b4: Listener & U32
  for b5: Listener & U32
  for b6: Listener & U32
  IO(U32)

def main_go(b, b2, b3, b4, b5, b6):
  (l1, port1) = b
  (l2, port2) = b2
  (l3, port3) = b3
  (l4, port4) = b4
  (l5, port5) = b5
  (l6, port6) = b6
  do IO<U32>:
    c1 : Chan(String) <- IO.fork(String, b_server_on(l1))
    c2 : Chan(String) <- IO.fork(String, b_server_once(l2))
    c3 : Chan(String) <- IO.fork(String, b_server_conc(l3))
    c4 : Chan(String) <- IO.fork(String, s_server_on(l4))
    c5 : Chan(String) <- IO.fork(String, s_server_once(l5))
    c6 : Chan(String) <- IO.fork(String, s_server_conc(l6))
    +s1 : U32 <- conns(2n, port1, 0)
    +s2 : U32 <- conns(1n, port2, 0)
    +s3 : U32 <- client_conc(port3)
    +s4 : U32 <- conns(2n, port4, 0)
    +s5 : U32 <- conns(1n, port5, 0)
    +s6 : U32 <- client_conc(port6)
    +total : U32 = (s1 + s2 + s3 + s4 + s5 + s6 : U32)
    return total

law main:
  IO(U32)

def main():
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, 18750)
    b2 : Listener & U32 <- listen_any(32n, 18760)
    b3 : Listener & U32 <- listen_any(32n, 18770)
    b4 : Listener & U32 <- listen_any(32n, 18700)
    b5 : Listener & U32 <- listen_any(32n, 18710)
    b6 : Listener & U32 <- listen_any(32n, 18720)
    +live : U32 <- main_go(b, b2, b3, b4, b5, b6)
    +pure : U32 = (buffered_bits() + stream_bits() : U32)
    +total : U32 = (live + pure : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|20
