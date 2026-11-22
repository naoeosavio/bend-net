# io (send_pump): o roteamento e a divisão do envio.
#
# Parte roteamento: o seed de leitura viaja dentro do Got, e a regra
# escolhe entre parar o envio, guardar o frame ou tratar no lugar. Um
# Got com octetos vence; um Got vazio mantém o resto do laço. Frames de
# outra stream guardam; WINDOW_UPDATE e GOAWAY nunca voltam.
# Parte divisão: x_chunks guarda o corpo uma vez, em ordem, em pedaços
# de x_max_send() octetos. O pedaço de um turno é o menor entre as duas
# janelas e o comprimento. Um lote divide de novo ao chegar nele.
# Pontos: 11 do roteamento mais 52 da divisão. Golden 63.
import Base
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def list_ok(got: List<&2, U32>, +want: List<&2, U32>) -> U32:
  b2u(U32.is_eq(HTTP.x_eq(got, want), 1))

# The synthetic Got the response sender builds: no frame, bytes in buf.
def synth(+b: List<&2, U32>) -> HTTP.Got:
  HTTP.GotOk{HTTP.Frame{0, 0, 0, 0, Nil{}}, b}

def route_ok(+typ: U32, +sid29: U32, +sid: U32, +cls: U32, +want: U32) -> U32:
  b2u(U32.is_eq(HTTP2.x_flow.route(typ, sid29, sid, cls), want))

def route_score() -> U32:
  # 1. a Got that carries bytes wins (the stash of a response send).
  +a : U32 = list_ok(HTTP2.httpx.carry(synth([9, 8]), [1, 2]), [9, 8])
  # 2. an empty Got leaves the loop's leftover authoritative (ack/ping).
  +b : U32 = list_ok(HTTP2.httpx.carry(synth(Nil{}), [1, 2]), [1, 2])
  # 3. an error Got leaves it too.
  +c : U32 = list_ok(HTTP2.httpx.carry(HTTP.GotErr{0, "next"}, [1, 2]), [1, 2])
  # 4. own-stream HEADERS: the send stops (the answer arrived).
  +d : U32 = route_ok(1, 5, 5, 0, 13)
  # 5. another stream's HEADERS: stash and keep sending.
  +e : U32 = route_ok(1, 5, 7, 0, 14)
  # 6. another stream's DATA: stash too.
  +f : U32 = route_ok(0, 5, 7, 0, 14)
  # 7. WINDOW_UPDATE: the sender handles it, nothing to hand back.
  +g : U32 = route_ok(8, 0, 7, 2, 12)
  # 8. the seed keeps wire order: accumulated, then the frame, then the
  #    rest of the recv. The count of credited DATA frames travels beside
  #    the seed, so the bytes carry no marker (TASK-068).
  +h : U32 = list_ok(HTTP2.x_flow.seed_add([1], 0, 0, 3, [7], [9]), [1, 0, 0, 1, 0, 0, 0, 0, 0, 3, 7, 9])
  # 9. the RST_STREAM of the stream being sent stops it (typed error).
  +i : U32 = route_ok(3, 7, 7, 3, 12)
  # 10. a sibling's RST_STREAM is stashed like any foreign frame: the
  #     drain filters it by sid (client.on.stream_cls), the sender must
  #     not fail the upload it is still feeding.
  +j : U32 = route_ok(3, 5, 7, 3, 14)
  # 11. GOAWAY is connection-level, never kept.
  +k : U32 = route_ok(7, 0, 7, 5, 12)
  (a + b + c + d + e + f + g + h + i + j + k : U32)

# A body of n bytes with distinct content, so a reorder or a lost byte
# changes the compared list.
def build_go(+n: Nat, +i: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      build_go(p, (i + 1 : U32), U32.and(i, 255) <> acc)

def build(+n: U32) -> List<&2, U32>:
  build_go(U32.to_nat(n), 0, Nil{})

def total_go(+chunks: List<&2, List<&2, U32>>, acc: U32) -> U32:
  match chunks:
    case Nil{}:
      acc
    case +h <> t:
      total_go(t, (acc + HTTP.x_len32(h) : U32))

def total(+chunks: List<&2, List<&2, U32>>) -> U32:
  total_go(chunks, 0)

# Every chunk but the last has the cap; the last one holds 1 to cap bytes.
def sizes_go(+chunks: List<&2, List<&2, U32>>) -> Bool:
  match chunks:
    case Nil{}:
      True{}
    case +h <> t:
      match t:
        case Nil{}:
          Bool.and(U32.is_gt(HTTP.x_len32(h), 0), U32.is_le(HTTP.x_len32(h), HTTP2.x_max_send()))
        case _:
          Bool.and(U32.is_eq(HTTP.x_len32(h), HTTP2.x_max_send()), sizes_go(t))

# The chunks a body of n bytes must produce: the ceiling of n over the cap.
def want_chunks(+n: U32) -> Nat:
  Nat.div(Nat.add(U32.to_nat(n), Nat.sub(U32.to_nat(HTTP2.x_max_send()), 1n)), U32.to_nat(HTTP2.x_max_send()))

# The chunk bytes at their place in the body, one chunk at a time.
def order_go(+chunks: List<&2, List<&2, U32>>, +rest: List<&2, U32>) -> Bool:
  match chunks:
    case Nil{}:
      True{}
    case +h <> t:
      +n : U32 = HTTP.x_len32(h)
      Bool.and(U32.is_eq(HTTP.x_eq(h, HTTP.x_take32(n, rest)), 1), order_go(t, HTTP.x_drop32(n, rest)))

def case_ok(+n: U32) -> U32:
  +body : List<&2, U32> = build(n)
  +chunks : List<&2, List<&2, U32>> = HTTP2.x_chunks(1000000n, body)
  +count : Bool = Nat.is_eq(List.length(&2, List<&2, U32>, chunks), want_chunks(n))
  +bytes : Bool = U32.is_eq(total(chunks), n)
  +order : Bool = order_go(chunks, body)
  U32.add(b2u(count), U32.add(b2u(bytes), U32.add(b2u(order), b2u(sizes_go(chunks)))))

# The first `left` chunks of a batch are full: a short one there would
# leave a frame on the wire without its bytes.
def head_full_go(+chunks: List<&2, List<&2, U32>>, left: Nat) -> Bool:
  match chunks left:
    case Nil{} _:
      True{}
    case _ 0n:
      True{}
    case +h <> t 1n+p:
      Bool.and(U32.is_eq(HTTP.x_len32(h), HTTP2.x_max_send()), head_full_go(t, p))

# One batch case: the count, the bytes, the order and the full heads.
def batch_ok(+n: U32, +left: Nat, +want: Nat) -> U32:
  +body : List<&2, U32> = build(n)
  +chunks : List<&2, List<&2, U32>> = HTTP2.x_chunks(left, body)
  +count : Bool = Nat.is_eq(List.length(&2, List<&2, U32>, chunks), want)
  +bytes : Bool = U32.is_eq(total(chunks), n)
  +order : Bool = order_go(chunks, body)
  +head : Bool = head_full_go(chunks, left)
  U32.add(b2u(count), U32.add(b2u(bytes), U32.add(b2u(order), b2u(head))))

# The chunk of one turn: the smallest of the two windows and the length.
def chunk_ok(+cw: U32, +sw: U32, +blen: U32, +want: U32) -> U32:
  b2u(U32.is_eq(HTTP2.x_chunk_of(cw, sw, blen), want))

def chunk_score() -> U32:
  # 1-4. an empty body has no chunk: no DATA frame to send.
  +e : U32 = case_ok(0)
  # 5-8. one byte.
  +a : U32 = case_ok(1)
  # 9-12. exactly one cap: one full chunk, not two.
  +b : U32 = case_ok(HTTP2.x_max_send())
  # 13-16. one cap plus one byte: a cap chunk and a one-byte last chunk.
  +c : U32 = case_ok((HTTP2.x_max_send() + 1 : U32))
  # 17-20. two caps: two full chunks, so the last chunk may equal the cap.
  +d : U32 = case_ok((HTTP2.x_max_send() * 2 : U32))
  # 21-24. six caps plus 1696 bytes: a short last chunk in a long body.
  +f : U32 = case_ok(100000)
  # 25. the stream window caps the chunk.
  +g : U32 = chunk_ok(65535, 100, HTTP2.x_max_send(), 100)
  # 26. the connection window caps it too.
  +h : U32 = chunk_ok(50, 65535, HTTP2.x_max_send(), 50)
  # 27. a short last chunk goes whole.
  +i : U32 = chunk_ok(65535, 65535, 1000, 1000)
  # 28. a full chunk goes whole.
  +j : U32 = chunk_ok(65535, 65535, HTTP2.x_max_send(), HTTP2.x_max_send())
  # 29-32. a two-chunk batch of a seven-chunk body: two full heads and
  # the 67232-byte rest as one chunk.
  +k : U32 = batch_ok(100000, 2n, 3n)
  # 33-36. no batch at all: the whole body rides as one chunk.
  +l : U32 = batch_ok(100000, 0n, 1n)
  # 37-40. the batch ends on a chunk boundary: no rest chunk.
  +m : U32 = batch_ok(HTTP2.x_max_send(), 1n, 1n)
  # 41-44. one byte past the batch: a one-byte rest chunk.
  +n : U32 = batch_ok((HTTP2.x_max_send() + 1 : U32), 1n, 2n)
  # 45-48. an empty body has no chunk, whatever the batch.
  +o : U32 = batch_ok(0, 5n, 0n)
  # 49-52. a batch that ends on the body: three full chunks, no rest.
  +p : U32 = batch_ok((HTTP2.x_max_send() * 3 : U32), 3n, 3n)
  (e + a + b + c + d + f + g + h + i + j + k + l + m + n + o + p : U32)

def main() -> IO(U32):
  do IO<U32>:
    +total : U32 = (route_score() + chunk_score() : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|63
