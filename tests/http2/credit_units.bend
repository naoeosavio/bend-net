# io (credit_units): as unidades de crédito do envio.
#
# Parte taxa: a contagem de WINDOW_UPDATE e de escritas TLS por MiB
# de corpo recebido. Um passo responde no máximo uma lista de octetos,
# e o laço escreve essa lista uma vez. Caso A com 64 DATA de 16384 em
# uma stream; caso B com 4 streams abaixo da metade da janela.
# Parte paga: o laço não credita um DATA duas vezes. A bomba de envio
# credita cada DATA que guarda e responde a contagem na frente do seed.
# O laço pula o crédito desses frames e decrementa a contagem.
# Pontos: 8 da taxa mais 10 da paga. Golden 18.
import Base
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# The body size, its frame size and the frame count of case A.
def BODY() -> U32:
  1048576

def FULL() -> U32:
  16384

def FRAMES() -> Nat:
  64n

# The bytes of one WINDOW_UPDATE frame: the 9-byte header and the
# 4-byte increment.
def WU_LEN() -> U32:
  13

# What the batch writes for 1 MiB: one write every two frames, and the
# connection frame of the pair plus the remainder of the last frame.
def WANT_WRITES() -> U32:
  32

def WANT_FRAMES() -> U32:
  63

# What case B writes: the connection crosses the half window twice.
def ROT_WRITES() -> U32:
  2

def ROT_FRAMES() -> U32:
  2

def weigh(is_ok: Bool, +weight: U32) -> U32:
  match is_ok:
    case True{}:
      weight
    case False{}:
      0

# One write for a step that has bytes to send, zero for an empty step.
def writes_go(is_empty: Bool) -> U32:
  match is_empty:
    case True{}:
      0
    case False{}:
      1

def writes_of(+bytes: List<&2, U32>) -> U32:
  writes_go(List.is_empty(&2, U32, bytes))

# Case A: FRAMES() frames of FULL() bytes on one stream. The last frame
# carries END_STREAM. The loop scores the run when the fuel ends.
def run_go(+n: Nat, +sid: U32, +is_last: Bool, +cpend: U32, +spend: List<&2, HTTP2.Pnd>, +writes: U32, +nb: U32) ->
  U32:
  match n:
    case 0n:
      +s1 : U32 = weigh(U32.is_eq(writes, WANT_WRITES()), 1)
      +s2 : U32 = weigh(U32.is_eq(nb, U32.mul(WANT_FRAMES(), WU_LEN())), 1)
      +s3 : U32 = weigh(U32.is_eq(cpend, 0), 1)
      +s4 : U32 = weigh(U32.is_eq(HTTP2.x_wu.of(spend, sid), 0), 1)
      (s1 + (s2 + (s3 + s4)) : U32)
    case 1n+m:
      +fin : Bool = Bool.and(is_last, Nat.is_eq(m, 0n))
      +w : U32 = writes_of(HTTP2.x_wu.bytes(cpend, spend, sid, FULL(), fin))
      +nb2 : U32 = (nb + HTTP.x_len32(HTTP2.x_wu.bytes(cpend, spend, sid, FULL(), fin)) : U32)
      run_go(m, sid, is_last, HTTP2.x_wu.next_cpend(cpend, FULL(), fin), HTTP2.x_wu.next_spend(spend, sid, FULL(), fin), (writes + w : U32), nb2)

# Case B: one frame on each of the four streams 1, 3, 5 and 7. Every
# stream pending stays below the half window; only the connection
# counter flushes.
def rot_go(+n: Nat, +sid: U32, +cpend: U32, +spend: List<&2, HTTP2.Pnd>, +writes: U32, +nb: U32) ->
  U32:
  match n:
    case 0n:
      +s1 : U32 = weigh(U32.is_eq(writes, ROT_WRITES()), 1)
      +s2 : U32 = weigh(U32.is_eq(nb, U32.mul(ROT_FRAMES(), WU_LEN())), 1)
      +s3 : U32 = weigh(U32.is_eq(cpend, 0), 1)
      +s4 : U32 = weigh(U32.is_eq(HTTP2.x_wu.of(spend, 7), FULL()), 1)
      (s1 + (s2 + (s3 + s4)) : U32)
    case 1n+m:
      +w : U32 = writes_of(HTTP2.x_wu.bytes(cpend, spend, sid, FULL(), False{}))
      +nb2 : U32 = (nb + HTTP.x_len32(HTTP2.x_wu.bytes(cpend, spend, sid, FULL(), False{})) : U32)
      rot_go(m, (sid + 2 : U32), HTTP2.x_wu.next_cpend(cpend, FULL(), False{}), HTTP2.x_wu.next_spend(spend, sid, FULL(), False{}), (writes + w : U32), nb2)

def rate_score() -> U32:
  (run_go(FRAMES(), 1, True{}, 0, Nil{}, 0, 0) + rot_go(4n, 1, 0, Nil{}, 0, 0) : U32)

def paid_score() -> U32:
  # 1-2. The paid test of the count.
  +a : U32 = b2u(HTTP2.x_pdc.paid(1))
  +b : U32 = b2u(Bool.not(HTTP2.x_pdc.paid(0)))
  # 3-4. The decrement, and the floor at zero.
  +c : U32 = b2u(U32.is_eq(HTTP2.x_pdc.dec(0), 0))
  +d : U32 = b2u(U32.is_eq(HTTP2.x_pdc.dec(3), 2))
  # 5-6. A DATA frame consumes a slot, another frame does not.
  +e : U32 = b2u(U32.is_eq(HTTP2.x_pdc.step(0, 2), 1))
  +f : U32 = b2u(U32.is_eq(HTTP2.x_pdc.step(1, 2), 2))
  # 7-9. The DATA frames of a seed: one, none, and two.
  +one : List<&2, U32> = HTTP2.x_flow.seed_add(Nil{}, 0, 16, 3, [7], Nil{})
  +head : List<&2, U32> = HTTP2.x_flow.seed_add(Nil{}, 1, 4, 3, [7], Nil{})
  +two : List<&2, U32> = HTTP2.x_flow.seed_add(one, 0, 0, 1, [9], Nil{})
  +g : U32 = b2u(U32.is_eq(HTTP2.x_pdc.count(one), 1))
  +h : U32 = b2u(U32.is_eq(HTTP2.x_pdc.count(head), 0))
  +i : U32 = b2u(U32.is_eq(HTTP2.x_pdc.count(two), 2))
  # 10. The seed keeps the peer flags exactly: the pump adds no bit.
  +j : U32 = b2u(U32.is_eq(HTTP.x_eq(one, [0, 0, 1, 0, 16, 0, 0, 0, 3, 7]), 1))
  (a + b + c + d + e + f + g + h + i + j : U32)

def main() -> IO(U32):
  do IO<U32>:
    +total : U32 = (rate_score() + paid_score() : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|18
