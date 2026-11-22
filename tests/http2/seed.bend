# io (seed): o seed de leitura do pump de envio.
#
# Parte join: o seed cresce até um upload inteiro e x_flow_join o anexa
# à cauda em duas passadas, sem recursão sobre a primeira lista (a causa
# do estouro de pilha da task-063 phase 7d).
# Parte pad: o seed do pump mantém o bit PADDED do DATA, e o corpo usa
# o comprimento declarado. HEADERS continua sem o bit.
# Pontos: 4 do join mais 6 do pad. Golden 10.
import Base
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def SEED_N() -> U32:
  100000

def TAIL_N() -> U32:
  31072

def SEED_B() -> U32:
  7

def TAIL_B() -> U32:
  9

# Tail builder: n copies of b.
@unsafe
def fill_go(n: Nat, +b: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      fill_go(p, b, b <> acc)

def fill(n: U32, +b: U32) -> List<&2, U32>:
  fill_go(U32.to_nat(n), b, Nil{})

# Tail count.
def len_go(+xs: List<&2, U32>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      len_go(t, (acc + 1 : U32))

def count(xs: List<&2, U32>) -> U32:
  len_go(xs, 0)

# Tail check: every byte holds b.
def all_go(+xs: List<&2, U32>, +b: U32, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case h <> t:
      all_go(t, b, Bool.and(ok, U32.is_eq(h, b)))

def all(xs: List<&2, U32>, +b: U32) -> Bool:
  all_go(xs, b, True{})

# Structural equality on short lists.
def eq_go(xs: List<&2, U32>, ys: List<&2, U32>) -> Bool:
  match xs ys:
    case Nil{} Nil{}:
      True{}
    case h1 <> t1 h2 <> t2:
      Bool.and(U32.is_eq(h1, h2), eq_go(t1, t2))
    case _ _:
      False{}

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# Checks: 1 empty, 2 small order, 3 big length, 4 boundary intact.
def run() -> IO(U32):
  do IO<U32>:
    +seed : List<&2, U32> = fill(SEED_N(), SEED_B())
    +tail : List<&2, U32> = fill(TAIL_N(), TAIL_B())
    +joined : List<&2, U32> = HTTP2.x_flow_join(seed, tail)
    +empty : Bool = U32.is_eq(count(HTTP2.x_flow_join(Nil{}, Nil{})), 0)
    +small : Bool = eq_go(HTTP2.x_flow_join([1, 2], [3, 4]), [1, 2, 3, 4])
    +big : Bool = U32.is_eq(count(joined), (SEED_N() + TAIL_N() : U32))
    +edge : Bool = Bool.and(U32.is_eq(count(HTTP.x_drop32(SEED_N(), joined)), TAIL_N()), all(HTTP.x_drop32(SEED_N(), joined), TAIL_B()))
    IO.pure(U32, U32.add(b2u(empty), U32.add(b2u(small), U32.add(b2u(big), b2u(edge)))))

# Corpo de 3 octetos com 2 de padding: o octeto de comprimento, o corpo,
# depois o padding.
def pad_pay() -> List<&2, U32>:
  [2, 1, 2, 3, 0, 0]

def got_unit(out: HTTP.UnitOut) -> List<&2, U32>:
  match out:
    case HTTP.Got{+unit, fin, +rest}:
      unit
    case HTTP.Bad{+code, +msg}:
      Nil{}
    case HTTP.NeedMore{+missing, +rest}:
      Nil{}
    case HTTP.End{+rest}:
      Nil{}

def frame_flags(f: HTTP.Frame) -> U32:
  match f:
    case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
      flags

def frame_pay(f: HTTP.Frame) -> List<&2, U32>:
  match f:
    case HTTP.Frame{+typ, +flags, +sid, +flen, +payload}:
      payload

def pad_score() -> U32:
  +seed : List<&2, U32> = HTTP2.x_flow.seed_add(Nil{}, 0, 8, 3, pad_pay(), Nil{})
  +fr : HTTP.Frame = HTTP2.x_frame_of(got_unit(HTTP2.x_parse(seed)))
  +fl : U32 = frame_flags(fr)
  +body : List<&2, U32> = HTTP2.x_data_body(frame_pay(fr), fl)
  +hseed : List<&2, U32> = HTTP2.x_flow.seed_add(Nil{}, 1, 8, 3, [7], Nil{})
  +hfl : U32 = frame_flags(HTTP2.x_frame_of(got_unit(HTTP2.x_parse(hseed))))
  +a : U32 = b2u(U32.is_eq(U32.and(fl, 8), 8))
  +b : U32 = b2u(U32.is_eq(HTTP.x_len32(body), 3))
  +c : U32 = b2u(U32.is_eq(HTTP.x_eq(body, [1, 2, 3]), 1))
  +d : U32 = b2u(U32.is_eq(hfl, 0))
  +e : U32 = b2u(U32.is_eq(HTTP2.x_f_seed(0, 8), 8))
  +f : U32 = b2u(U32.is_eq(HTTP2.x_f_seed(1, 8), 0))
  (a + b + c + d + e + f : U32)

def main() -> IO(U32):
  do IO<U32>:
    +join : U32 <- run()
    +pad : U32 = pad_score()
    +total : U32 = (join + pad : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|10
