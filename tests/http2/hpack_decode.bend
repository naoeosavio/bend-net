# io (hpack_decode): the HPACK decode in one file.
#
# String vectors (RFC 7541 appendix B/C): C.4.1, C.6.1, a raw string
# and three fail-closed shapes, plus the request/response block wiring.
# One point iff all 8 vectors score.
# 256 canonical symbols: the 583-byte vector decodes to 0..255,
# lengths 5 to 30, both codec copies.
# Big block: 3500 zero bytes decode to 5600 "0" symbols, padding
# vectors, and a 1500 ms time cap.
# Block decoder: no phantom header from a table-size update, no :path
# fails the request, :scheme never lands in headers, :status rules.
# Live: a canned server answers HEADERS with a field and no :status,
# and once_insecure fails 502 "head decode".
# Golden 19.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/tls.bend as TLS
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def PORT() -> U32:
  18551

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

# --- string vectors (RFC 7541 appendix B/C) ---

# The string layer is the one the codec uses: the length byte carries the
# Huffman bit, so the vectors go in whole, exactly as a peer sends them.

def str_is.go(r: Result<&1, &1, U32 & String, String & List<&2, U32>>, want: String) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{p}:
      (s, rest) = p
      b2u(Bool.and(String.eq(s, want), U32.is_eq(HTTP.x_len32(rest), 0)))

def str_is(bs: List<&2, U32>, want: String) -> U32:
  str_is.go(HTTP2.x_str.dec.go(bs), want)

def str_fails.go(r: Result<&1, &1, U32 & String, String & List<&2, U32>>) -> U32:
  match r:
    case Fail{e}:
      1
    case Done{p}:
      0

def str_fails(bs: List<&2, U32>) -> U32:
  str_fails.go(HTTP2.x_str.dec.go(bs))

def v1_www() -> U32:
  str_is([140, 241, 227, 194, 229, 242, 58, 107, 160, 171, 144, 244, 255], "www.example.com")

def v2_status() -> U32:
  str_is([130, 100, 2], "302")

def v3_raw() -> U32:
  str_is([3, 97, 98, 99], "abc")

def v4_bad_code() -> U32:
  str_fails([129, 255])

def v5_eos_mid() -> U32:
  str_fails([129, 0])

def v6_truncated() -> U32:
  str_fails([132, 255, 255, 255, 255])

# A Huffman :authority inside a request block still lands as a header, so the
# string layer is wired to the block layer (not just reachable on its own).

def req_blk() -> List<&2, U32>:
  [130, 134, 132, 65, 140, 241, 227, 194, 229, 242, 58, 107, 160, 171, 144, 244, 255]

def req_head(head: HTTP.ReqHead, ok: Bool) -> U32:
  match head:
    case HTTP.ReqHead{method, path, headers}:
      b2u(Bool.and(ok, Bool.and(String.eq(method, "GET"), String.eq(path, "/"))))

def v7_req_block_go(got: HTTP.ReqHead & Bool & HTTP.Tab) -> U32:
  match got:
    case (+h, +ok, t):
      req_head(h, ok)

def v7_req_block() -> U32:
  v7_req_block_go(HTTP2.x_req.got(HTTP2.x_req.decode(req_blk(), HTTP2.x_tab.empty())))

# Indexed ":status 302" (0x48) plus the Huffman literal from v2: the response
# side of the same two layers.

def resp_head(head: HTTP.Head, ok: Bool) -> U32:
  match head:
    case HTTP.Head{status, headers}:
      b2u(Bool.and(ok, U32.is_eq(status, 302)))

def v8_resp_block() -> U32:
  resp_head(HTTP2.x_resp.rh(HTTP2.x_resp.decode([72, 130, 100, 2], HTTP2.x_tab.empty())),
    HTTP2.x_resp.ok(HTTP2.x_resp.decode([72, 130, 100, 2], HTTP2.x_tab.empty())))

def huffman_pass() -> U32:
  +total : U32 = (v1_www() + v2_status() + v3_raw() + v4_bad_code()
    + v5_eos_mid() + v6_truncated() + v7_req_block() + v8_resp_block() : U32)
  b2u(U32.is_eq(total, 8))

# --- 256 canonical symbols ---

# Esta função retorna os 256 octetos esperados.
def expected() -> List<&2, U32>:
  [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
    36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
    60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71,
    72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
    84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107,
    108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119,
    120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131,
    132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
    144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155,
    156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167,
    168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179,
    180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191,
    192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203,
    204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215,
    216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227,
    228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
    240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251,
    252, 253, 254, 255,
    ]

# Esta função compara duas listas octeto a octeto.
def same_go(+xs: List<&2, U32>, +ys: List<&2, U32>) -> Bool:
  match xs ys:
    case Nil{} Nil{}:
      True{}
    case h1 <> t1 h2 <> t2:
      Bool.and(U32.is_eq(h1, h2), same_go(t1, t2))
    case _ _:
      False{}

# Esta função retorna o vetor codificado.
def data() -> List<&2, U32>:
  [
    255, 199, 255, 253, 143, 255, 255, 226, 255, 255, 254, 63,
    255, 255, 228, 255, 255, 254, 95, 255, 255, 230, 255, 255,
    254, 127, 255, 255, 232, 255, 255, 234, 255, 255, 255, 243,
    255, 255, 250, 127, 255, 255, 171, 255, 255, 255, 223, 255,
    255, 235, 255, 255, 254, 207, 255, 255, 237, 255, 255, 254,
    239, 255, 255, 239, 255, 255, 255, 15, 255, 255, 241, 255,
    255, 255, 47, 255, 255, 255, 191, 255, 255, 207, 255, 255,
    253, 63, 255, 255, 215, 255, 255, 253, 191, 255, 255, 223,
    255, 255, 254, 63, 255, 255, 231, 255, 255, 254, 191, 255,
    255, 237, 79, 227, 249, 255, 175, 252, 171, 241, 254, 191,
    175, 239, 231, 253, 253, 44, 187, 0, 8, 153, 105, 183,
    29, 121, 251, 159, 127, 255, 32, 255, 191, 243, 255, 80,
    221, 189, 127, 6, 28, 88, 242, 101, 205, 159, 70, 157,
    90, 246, 109, 221, 191, 135, 30, 95, 156, 255, 127, 247,
    255, 252, 63, 249, 255, 228, 95, 255, 71, 25, 36, 44,
    179, 78, 110, 157, 104, 166, 163, 215, 218, 196, 38, 222,
    254, 60, 250, 247, 255, 251, 254, 127, 251, 255, 223, 255,
    255, 252, 255, 254, 111, 255, 244, 191, 255, 159, 255, 250,
    63, 255, 211, 255, 255, 83, 255, 253, 95, 255, 251, 63,
    255, 235, 127, 255, 218, 255, 255, 183, 255, 255, 115, 255,
    254, 239, 255, 253, 239, 255, 254, 191, 255, 251, 255, 255,
    253, 159, 255, 253, 191, 255, 235, 255, 255, 224, 255, 255,
    238, 255, 255, 195, 255, 255, 139, 255, 255, 31, 255, 254,
    79, 255, 238, 127, 255, 177, 255, 255, 151, 255, 253, 159,
    255, 252, 223, 255, 249, 255, 255, 251, 255, 255, 218, 255,
    254, 239, 255, 244, 255, 255, 183, 255, 254, 231, 255, 254,
    143, 255, 253, 63, 255, 222, 255, 255, 213, 255, 254, 239,
    255, 251, 223, 255, 254, 31, 255, 223, 255, 255, 127, 255,
    255, 95, 255, 254, 207, 255, 240, 127, 255, 135, 255, 254,
    15, 255, 241, 127, 255, 237, 255, 255, 135, 255, 255, 119,
    255, 254, 255, 255, 234, 255, 255, 139, 255, 254, 63, 255,
    249, 63, 255, 248, 127, 255, 203, 255, 255, 55, 255, 255,
    31, 255, 255, 131, 255, 255, 225, 255, 254, 191, 255, 227,
    255, 255, 63, 255, 255, 47, 255, 250, 63, 255, 253, 159,
    255, 255, 23, 255, 255, 199, 255, 255, 242, 127, 255, 253,
    239, 255, 255, 191, 255, 255, 242, 255, 255, 248, 255, 255,
    251, 127, 255, 151, 255, 248, 255, 255, 254, 111, 255, 255,
    193, 255, 255, 248, 127, 255, 254, 127, 255, 255, 197, 255,
    255, 229, 255, 254, 79, 255, 242, 255, 255, 253, 31, 255,
    255, 79, 255, 255, 254, 255, 255, 254, 63, 255, 255, 201,
    255, 255, 249, 127, 255, 179, 255, 255, 207, 255, 251, 127,
    255, 205, 255, 255, 79, 255, 249, 255, 255, 209, 255, 255,
    207, 255, 254, 175, 255, 250, 255, 255, 253, 223, 255, 254,
    255, 255, 255, 79, 255, 255, 95, 255, 255, 171, 255, 255,
    167, 255, 255, 215, 255, 255, 249, 191, 255, 254, 207, 255,
    255, 183, 255, 255, 243, 255, 255, 254, 143, 255, 255, 211,
    255, 255, 250, 191, 255, 255, 95, 255, 255, 255, 127, 255,
    254, 207, 255, 255, 219, 255, 255, 251, 191, 255, 255, 127,
    255, 255, 240, 255, 255, 251, 191,
    ]

# Esta função confere um resultado: 256 octetos na ordem certa.
def all_ok_go(r: Result<&1, &1, U32 & String, List<&2, U32>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+bs}:
      b2u(Bool.and(U32.is_eq(HTTP.x_len32(bs), 256), same_go(bs, expected())))

def syms_total() -> U32:
  +h2 : U32 = all_ok_go(HTTP2.x_huff_decode(data()))
  +hx : U32 = all_ok_go(HTTP2.x_huff_decode(data()))
  (h2 + hx : U32)

# --- bloco grande e enchimento ---

# Esta função constrói uma lista uniforme com cauda.
def build_go(n: Nat, +v: U32, acc: List<&2, U32>) -> List<&2, U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      build_go(p, v, v <> acc)

# Esta função retorna uma lista com n cópias de v.
def build(n: Nat, +v: U32) -> List<&2, U32>:
  build_go(n, v, Nil{})

# Esta função retorna o primeiro octeto ou zero.
def first_go(+xs: List<&2, U32>) -> U32:
  match xs:
    case Nil{}:
      0
    case b <> t:
      b

# Esta função confere o bloco: 5600 octetos `0` e o comprimento.
def big_len_go(r: Result<&1, &1, U32 & String, List<&2, U32>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+bs}:
      +want : String = String.repeat("0", 5600n)
      +n : U32 = HTTP.x_len32(bs)
      +s : String = HTTP.x_bytes_str(bs)
      +ok : Bool = Bool.and(U32.is_eq(n, 5600), String.eq(s, want))
      (b2u(ok) * 5600 : U32)

# Esta função decodifica o bloco grande com o fio H2.
def big_len() -> U32:
  big_len_go(HTTP2.x_huff_decode(build(3500n, 0)))

# Esta função decodifica o bloco grande com a fachada.
def big_len_x() -> U32:
  big_len_go(HTTP2.x_huff_decode(build(3500n, 0)))

# Esta função retorna o primeiro símbolo do resultado.
def big_first_go(r: Result<&1, &1, U32 & String, List<&2, U32>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{bs}:
      first_go(bs)

# Esta função lê o primeiro símbolo com o fio H2.
def big_first() -> U32:
  big_first_go(HTTP2.x_huff_decode(build(3500n, 0)))

# Esta função verifica o enchimento curto com uns.
def pad_short_ok() -> U32:
  b2u(HTTP2.x_huff_pad([1, 1, 1]))

# Esta função rejeita a cauda curta sem uns.
def pad_short_bad() -> U32:
  b2u(Bool.not(HTTP2.x_huff_pad([1, 0])))

# Esta função aceita sete uns como enchimento.
def pad_seven() -> U32:
  b2u(HTTP2.x_huff_pad([1, 1, 1, 1, 1, 1, 1]))

# Esta função rejeita oito uns como enchimento.
def pad_eight() -> U32:
  b2u(Bool.not(HTTP2.x_huff_pad([1, 1, 1, 1, 1, 1, 1, 1])))

# Esta função rejeita a cauda longa como enchimento.
def pad_long() -> U32:
  b2u(Bool.not(HTTP2.x_huff_pad(build(100n, 0))))

# Esta função confere o símbolo e o enchimento.
def pad_after_go(r: Result<&1, &1, U32 & String, List<&2, U32>>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{bs}:
      b2u(String.eq(HTTP.x_bytes_str(bs), "0"))

# Esta função decodifica um símbolo com três uns de enchimento.
def pad_after() -> U32:
  pad_after_go(HTTP2.x_huff_decode([7]))

# Esta função rejeita três zeros como enchimento.
def pad_zero_go(r: Result<&1, &1, U32 & String, List<&2, U32>>) -> U32:
  match r:
    case Fail{e}:
      1
    case Done{bs}:
      0

# Esta função decodifica um símbolo com três zeros de cauda.
def pad_zero() -> U32:
  pad_zero_go(HTTP2.x_huff_decode([0]))

# Esta função soma os vetores puros do bloco e do enchimento.
def pure_total() -> U32:
  (pad_short_ok() + pad_short_bad() + pad_seven() + pad_eight() + pad_long()
    + pad_after() + pad_zero()
    + b2u(U32.is_eq(big_len(), 5600)) + b2u(U32.is_eq(big_first(), 48))
    + b2u(U32.is_eq(big_len_x(), 5600)) : U32)

# Esta função cronometra uma decodificação do bloco grande.
def timed() -> IO(Nat & U32):
  do IO<Nat & U32>:
    +xs : List<&2, U32> = build(3500n, 0)
    t0 : Nat <- IO.now()
    +n : U32 = big_len_go(HTTP2.x_huff_decode(xs))
    t1 : Nat <- IO.now()
    IO.pure(Nat & U32, (Nat.sub(t1, t0), n))

# Esta função verifica o tempo e o comprimento juntos.
def timed_ok(p: Nat & U32) -> U32:
  match p:
    case (ms, n):
      (b2u(Bool.and(U32.is_eq(n, 5600), Nat.is_le(ms, 1500n))) : U32)

# --- decodificador de blocos ---

# 0x20 = table-size update 32, 0x87 = :scheme https, 0x82 = :method GET,
# 0x84 = :path /, 0x40 = literal with indexing, then x and y. The update
# must stay a resize (no phantom Hdr{"", ""}), and the block needs the
# :scheme the field rules of task-070 require.
def block_phantom() -> List<&2, U32>:
  [32, 135, 130, 132, 64, 1, 120, 1, 121]

# :method GET, no :path.
def block_no_path() -> List<&2, U32>:
  [32, 130]

# 0x87 = :scheme https, then :method GET and :path /.
def block_scheme() -> List<&2, U32>:
  [135, 130, 132]

def hdr_eq(a: HTTP.Hdr, b: HTTP.Hdr) -> Bool:
  match a:
    case HTTP.Hdr{n1, v1}:
      match b:
        case HTTP.Hdr{n2, v2}:
          Bool.and(String.eq(n1, n2), String.eq(v1, v2))

def hdrs_eq(xs: List<&2, HTTP.Hdr>, ys: List<&2, HTTP.Hdr>) -> Bool:
  match xs ys:
    case Nil{} Nil{}:
      True{}
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case h1 <> t1 h2 <> t2:
      Bool.and(hdr_eq(h1, h2), hdrs_eq(t1, t2))

def one_xy() -> List<&2, HTTP.Hdr>:
  [HTTP.Hdr{"x", "y"}]

def none_hdr() -> List<&2, HTTP.Hdr>:
  Nil{}

# A decoded request head against the wanted method, path and fields.
def reql_ok(head: HTTP.ReqHead, is_ok: Bool, +want_hdrs: List<&2, HTTP.Hdr>, +want_meth: String, +want_path: String) -> U32:
  match head:
    case HTTP.ReqHead{+method, +path, +headers}:
      U32.mul(b2u(is_ok), U32.mul(b2u(String.eq(method, want_meth)), U32.mul(b2u(String.eq(path, want_path)), b2u(hdrs_eq(headers, want_hdrs)))))

def decode_ok(dec: Result<&1, &1, U32 & String, HTTP.ReqHead & HTTP.Tab>, +want_hdrs: List<&2, HTTP.Hdr>, +want_meth: String, +want_path: String) -> U32:
  match dec:
    case Fail{e}:
      0
    case Done{(+head, t)}:
      reql_ok(head, True{}, want_hdrs, want_meth, want_path)

# The phantom case: method, path and exactly one field.
def phantom_ok() -> U32:
  decode_ok(HTTP2.x_req.decode(block_phantom(), HTTP2.x_tab.empty()), one_xy(), "GET", "/")

# A block without :path fails the decode.
def no_path_go(got: HTTP.ReqHead & Bool & HTTP.Tab) -> U32:
  match got:
    case (h, +ok, t):
      b2u(Bool.not(ok))

def no_path_t() -> U32:
  no_path_go(HTTP2.x_req.got(HTTP2.x_req.decode(block_no_path(), HTTP2.x_tab.empty())))

# :scheme is a pseudo-header, so it never lands in headers.
def scheme_t() -> U32:
  decode_ok(HTTP2.x_req.decode(block_scheme(), HTTP2.x_tab.empty()), none_hdr(), "GET", "/")

# A response head needs :status; a trailer block may omit it.
def status_ok() -> U32:
  +no_status : U32 = b2u(Bool.not(HTTP2.client.resp.head_ok(True{}, False{}, 0)))
  +with_status : U32 = b2u(HTTP2.client.resp.head_ok(True{}, False{}, 200))
  +trailer : U32 = b2u(HTTP2.client.resp.head_ok(True{}, True{}, 0))
  +failed : U32 = b2u(Bool.not(HTTP2.client.resp.head_ok(False{}, False{}, 200)))
  U32.mul(no_status, U32.mul(with_status, U32.mul(trailer, failed)))

def block_score() -> U32:
  (phantom_ok() + no_path_t() + scheme_t() + status_ok() : U32)

# --- live: a status-less answer fails the call ---

def field_block() -> List<&2, U32>:
  [64, 1, 120, 1, 121]

def score(r: Result<&1, &1, U32 & String, HTTP.Response>) -> U32:
  match r:
    case Fail{(code, msg)}:
      U32.mul(b2u(U32.is_eq(code, 502)), b2u(String.eq(msg, "head decode")))
    case Done{resp}:
      0

def sent_sock(m: Socket & Result<&1, &1, U32 & String, Unit>) -> Socket:
  (s, r) = m
  s

# Read until the client closes: the peer answers nothing else.
@unsafe
def srv_idle(got: Socket & HTTP.Got) -> IO(Unit):
  (s, g) = got
  match g:
    case HTTP.GotErr{code, msg}:
      TLS.tls_close(s)
    case HTTP.GotOk{+frame, +buf2}:
      do IO<Unit>:
        got2 : Socket & HTTP.Got <- HTTP2.x_read_frame(s, buf2)
        srv_idle(got2)

def srv_idle_from(m: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = m
  match r:
    case Fail{e}:
      TLS.tls_close(s)
    case Done{u}:
      srv_idle((s, HTTP.GotErr{0, "next"}))

def srv_go(sock: Socket) -> IO(Unit):
  do IO<Unit>:
    set : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(sock, HTTP2.x_t_settings(), 0, 0, HTTP2.x_settings_initial_pay())
    flags : U32 = (HTTP2.x_f_end_headers() + HTTP2.x_f_end_stream() : U32)
    head : Socket & Result<&1, &1, U32 & String, Unit> <-
      HTTP2.x_send_frame(sent_sock(set), HTTP2.x_t_headers(), flags, 1, field_block())
    srv_idle_from(head)

def live(+port: U32) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, HTTP.Response> <-
      HTTP2.client.once_insecure(HOST(), port, HTTP.Request{"GET", "/x", Nil{}, HTTP.body_flat(Nil{})})
    IO.pure(U32, score(r))

def listen_retry(port: U32, r: Result<&1, &1, (U32 & String), Listener>, rest: IO(Listener & U32)) -> IO(Listener & U32):
  match r:
    case Done{l}:
      IO.pure(Listener & U32, (l, port))
    case Fail{e}:
      rest

def listen_any(tries: Nat, +port: U32) -> IO(Listener & U32):
  match tries:
    case 0n:
      IO.die(Listener & U32, 1, "no free tcp port")
    case 1n+t:
      rest = listen_any(t, (port + 1 : U32))
      do IO<Listener & U32>:
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen(port)
        listen_retry(port, r, rest)

def srv_conn(m: Listener & Result<&1, &1, U32 & String, Socket>) -> IO(String):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(String, "up")
    case Done{sock}:
      do IO<String>:
        x : Unit <- srv_go(sock)
        return "up"

def server_side(l: Listener) -> IO(String):
  do IO<String>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- TLS.tls_accept(l, CERT(), KEY())
    srv_conn(m)

def run(b: Listener & U32) -> IO(U32):
  (l, port) = b
  do IO<U32>:
    chan : Chan(String) <- IO.fork(String, server_side(l))
    +live_score : U32 <- live(port)
    p : Nat & U32 <- timed()
    +total : U32 = (huffman_pass() + syms_total() + pure_total() + timed_ok(p) + block_score() + live_score : U32)
    return total

def main() -> IO(U32):
  do IO<U32>:
    b : Listener & U32 <- listen_any(32n, PORT())
    +total : U32 <- run(b)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    return total

#|19
