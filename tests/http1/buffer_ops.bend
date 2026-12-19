# io (buffer_ops): o buffer nativo com refcount, slice sem cópia,
# leitura de byte sem cópia e liberação. Golden 11.
import Base
import ../../lib/buffer.bend as BUF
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

# Compara uma lista de bytes com um texto.
def bytes_eq(+xs: List<&2, U32>, +want: String) -> U32:
  b2u(U32.is_eq(HTTP.x_eq(xs, HTTP.x_str_bytes(want)), 1))

# Verifica que não há buffer vivo.
def step_live_end(score: U32) -> IO(U32):
  do IO<U32>:
    live : U32 <- BUF.buf_live()
    IO.pure(U32, add_bool(score, U32.is_eq(live, 0)))

# Solta o buffer original.
def step_release(b: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    u : Unit <- BUF.buf_release(b)
    step_live_end(score)

# Verifica os bytes do buffer original.
def read_orig_got(res: Socket & List<&2, U32>, score: U32) -> IO(U32):
  match res:
    case (b, xs):
      step_release(b, add_u32(score, bytes_eq(xs, "hello")))

# Lê os bytes do buffer original.
def step_read_orig(orig: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & List<&2, U32> <- BUF.buf_read(orig, 0, 5)
    read_orig_got(r, score)

# Verifica o buffer vivo depois de soltar a slice.
def step_live_mid(orig: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    live : U32 <- BUF.buf_live()
    z : U32 <- step_read_orig(orig,
      add_bool(score, U32.is_eq(live, 1)))
    return z

# Verifica um buffer vivo com a slice e solta a slice.
def step_live(orig: Socket, s: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    live : U32 <- BUF.buf_live()
    u : Unit <- BUF.buf_release(s)
    z : U32 <- step_live_mid(orig, add_bool(score, U32.is_eq(live, 1)))
    return z

# Verifica o byte zero da slice.
def peek_slice_got(res: Socket & U32, orig: Socket,
                   score: U32) -> IO(U32):
  match res:
    case (s2, got):
      step_live(orig, s2, add_bool(score, U32.is_eq(got, 101)))

# Lê o byte zero da slice.
def step_slice_peek(orig: Socket, s: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & U32 <- BUF.buf_peek(s, 0)
    peek_slice_got(r, orig, score)

# Verifica os bytes da slice.
def read_slice_got(res: Socket & List<&2, U32>, orig: Socket,
                   score: U32) -> IO(U32):
  match res:
    case (s2, xs):
      step_slice_peek(orig, s2,
        add_u32(score, bytes_eq(xs, "ell")))

# Lê os bytes da slice.
def step_slice_read(orig: Socket, s: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & List<&2, U32> <- BUF.buf_read(s, 0, 3)
    read_slice_got(r, orig, score)

# Verifica a contagem da slice.
def len_slice_got(res: Socket & U32, orig: Socket,
                  score: U32) -> IO(U32):
  match res:
    case (s2, n):
      step_slice_read(orig, s2, add_bool(score, U32.is_eq(n, 3)))

# Lê a contagem da slice.
def step_slice_len(orig: Socket, s: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & U32 <- BUF.buf_len(s)
    len_slice_got(r, orig, score)

# Separa o handle original e a slice.
def slice_got(res: Socket & Socket, score: U32) -> IO(U32):
  match res:
    case (b, s):
      step_slice_len(b, s, score)

# Cria a slice "ell".
def step_slice(orig: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & Socket <- BUF.buf_slice(orig, 1, 3)
    slice_got(r, score)

# Verifica o byte na posição 4.
def peek4_got(res: Socket & U32, score: U32) -> IO(U32):
  match res:
    case (b, got):
      step_slice(b, add_bool(score, U32.is_eq(got, 111)))

# Lê o byte na posição 4.
def step_peek4(b: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & U32 <- BUF.buf_peek(b, 4)
    peek4_got(r, score)

# Verifica o byte na posição 1.
def peek1_got(res: Socket & U32, score: U32) -> IO(U32):
  match res:
    case (b, got):
      step_peek4(b, add_bool(score, U32.is_eq(got, 101)))

# Lê o byte na posição 1.
def step_peek1(b: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & U32 <- BUF.buf_peek(b, 1)
    peek1_got(r, score)

# Verifica os bytes completos.
def read_got(res: Socket & List<&2, U32>, score: U32) -> IO(U32):
  match res:
    case (b, xs):
      step_peek1(b, add_u32(score, bytes_eq(xs, "hello")))

# Lê os bytes completos.
def step_read(b: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & List<&2, U32> <- BUF.buf_read(b, 0, 5)
    read_got(r, score)

# Verifica a contagem depois dos dois pushes.
def len_got(res: Socket & U32, score: U32) -> IO(U32):
  match res:
    case (b, n):
      step_read(b, add_bool(score, U32.is_eq(n, 5)))

# Lê a contagem depois dos dois pushes.
def step_len(b: Socket, score: U32) -> IO(U32):
  do IO<U32>:
    r : Socket & U32 <- BUF.buf_len(b)
    len_got(r, score)

# Retorna a lista de palavras de uma visão Bytes.
def bytes_words(bs: HTTP.Bytes) -> List<&2, U32>:
  match bs:
    case HTTP.Bytes{+buf, len, whole, packed}:
      buf

# Retorna as palavras empacotadas de "lo".
def packed_lo() -> List<&2, U32>:
  bytes_words(HTTP.x_pack32(HTTP.x_str_bytes("lo")))

# Roda a cadeia: push plano, push empacotado, slice e release.
def main() -> IO(U32):
  do IO<U32>:
    b : Socket <- BUF.buf_new()
    b1 : Socket <- BUF.buf_push(b, HTTP.x_str_bytes("hel"), 3, False{})
    b2 : Socket <- BUF.buf_push(b1, packed_lo(), 2, True{})
    +total : U32 <- step_len(b2, 0)
    w : Unit <- IO.print(U32.show(total))
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, total)

#|11
