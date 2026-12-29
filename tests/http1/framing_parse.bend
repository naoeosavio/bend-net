# http1 (framing_parse): the parser guards of task-089.
#
# 1. Content-Length past U32 is 400, not 0. "4294967296" reads as None
#    in U32.read; the old fold turned None into 0 and served a body of
#    the wrong length.
# 2. A normal Content-Length stays clean.
# 3. A chunk size with 9 hex digits is 400. size * 16 + d wrapped U32;
#    "100000001" became 1 and framed one byte.
# 4. Eight digits still parse: "00000001" frames the one-byte body "A".
# 5. Leading zeros do not count as digits: "000000001" is still 1.
# 6. A 9-digit value that overflows U32 is 400: "FFFFFFFFF".
# 7. The HEAD render prints the explicit length and no body.
# 8. A handler Content-Length wins; without one, the body length is used.
# 9. Non-hex byte in the size line is 400; 0x0FFFFFFF is not an overflow.
# 10. req_len counts the bytes of an H1Req rope body.
# 11. req_flat flattens the H1Req rope body to the original bytes.
#
# Golden 13.
import Base
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def cl_bad(v: String) -> U32:
  b2u(U32.is_eq(HTTP1.server.head_err(
    [HTTP.Hdr{"Host", "a"}, HTTP.Hdr{"Content-Length", v}], True{}), 400))

def bad_code(out: HTTP.ChunkSt & HTTP.UnitOut, +code: U32) -> U32:
  match out:
    case (st, o):
      match o:
        case HTTP.Bad{c, msg}:
          b2u(U32.is_eq(c, code))
        case _:
          0

def got_a(out: HTTP.ChunkSt & HTTP.UnitOut) -> U32:
  match out:
    case (st, o):
      match o:
        case HTTP.Got{+unit, fin, rest}:
          U32.mul(b2u(U32.is_eq(HTTP.x_len32(unit), 1)),
            b2u(U32.is_eq(HTTP.x_eq(unit, [65]), 1)))
        case _:
          0

def head_len_ok() -> U32:
  b2u(String.eq(HTTP.x_bytes_str(HTTP1.x_h1.show_resp_head_len(200, Nil{}, 3)),
    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"))

def step(s: String) -> HTTP.ChunkSt & HTTP.UnitOut:
  HTTP1.x_h1.chunk_unit(HTTP1.x_h1.chunk_step(HTTP1.x_h1.chunk_init(), HTTP.x_str_bytes(s)))

def req_rope() -> HTTP1.H1Req:
  HTTP1.H1Req{"POST", "/rope", Nil{}, HTTP.body_rope(HTTP.x_rope_of([HTTP.x_str_bytes("lo"), HTTP.x_str_bytes("hel")]), 5)}

def req_len_ok() -> U32:
  b2u(U32.is_eq(HTTP1.x_h1.req_len(req_rope()), 5))

def req_flat_ok() -> U32:
  b2u(U32.is_eq(HTTP.x_eq(HTTP1.x_h1.req_flat(req_rope()), HTTP.x_str_bytes("hello")), 1))

def main() -> IO(U32):
  do IO<U32>:
    a : U32 = cl_bad("4294967296")
    b : U32 = b2u(U32.is_eq(HTTP1.server.head_err(
      [HTTP.Hdr{"Host", "a"}, HTTP.Hdr{"Content-Length", "5"}], True{}), 0))
    c : U32 = bad_code(step("100000001\r\n"), 400)
    d : U32 = got_a(step("00000001\r\nA\r\n0\r\n\r\n"))
    e : U32 = got_a(step("000000001\r\nA\r\n0\r\n\r\n"))
    f : U32 = bad_code(step("FFFFFFFFF\r\n"), 400)
    g : U32 = head_len_ok()
    h : U32 = b2u(U32.is_eq(HTTP1.x_h1.head_clen(
      [HTTP.Hdr{"Content-Length", "7"}], HTTP.x_str_bytes("abc")), 7))
    i : U32 = b2u(U32.is_eq(HTTP1.x_h1.head_clen(Nil{}, HTTP.x_str_bytes("abc")), 3))
    j : U32 = bad_code(step("0g\r\n"), 400)
    k : U32 = b2u(U32.is_eq(HTTP1.x_h1.chunk_size.st(U32.is_gt(268435455, 268435455)), 7))
    l : U32 = req_len_ok()
    m : U32 = req_flat_ok()
    +total : U32 = (a + b + c + d + e + f + g + h + i + j + k + l + m : U32)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|13
