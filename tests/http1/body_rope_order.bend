# io (body_rope_order): três folhas distintas passam ao body_rope em ordem
# inversa. body_bytes e body_frame devem entregar "abcdefghi".
# Golden 3.
import Base
import ../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

# Esta função monta um corpo de três folhas na ordem do fio.
def three_body() -> HTTP.Body:
  HTTP.body_rope(
    HTTP.x_rope_of([
      HTTP.x_str_bytes("ghi"),
      HTTP.x_str_bytes("def"),
      HTTP.x_str_bytes("abc")]), 9)

# Esta função coleta os frames na ordem lida.
def frame_collect(fuel: Nat,
  res: Maybe<&2, HTTP.Bytes> & HTTP.Body,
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

# Esta função conta as folhas coletadas.
def leaf_count(xs: List<&2, HTTP.Bytes>) -> U32:
  match xs:
    case Nil{}:
      0
    case _ <> t:
      (leaf_count(t) + 1 : U32)

def main() -> IO(U32):
  do IO<U32>:
    +b : HTTP.Body = three_body()
    +ok_bytes : U32 = b2u(U32.is_eq(
      HTTP.x_eq(HTTP.body_bytes(b), HTTP.x_str_bytes("abcdefghi")), 1))
    +leaves : List<&2, HTTP.Bytes> = frame_collect(3n, HTTP.body_frame(three_body()), Nil{})
    +ok_frames : U32 = b2u(U32.is_eq(
      HTTP.x_eq(HTTP.x_rope_cat(leaves), HTTP.x_str_bytes("abcdefghi")), 1))
    +ok_count : U32 = b2u(U32.is_eq(leaf_count(leaves), 3))
    +total : U32 = (ok_bytes + ok_frames + ok_count : U32)
    w : Unit <- IO.print(U32.show(total))
    IO.pure(U32, total)

#|3
