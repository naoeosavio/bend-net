import Base

# O buffer nativo imutável tem um handle opaco e afinidade.
# A Base não tem uma lei de handle de usuário. O compilador só aceita
# as leis File, Socket, Listener, Window, Audio e Chan. Um tipo Type
# local não serve como handle: o codegen C apaga o valor.
# O buffer usa a lei Socket como handle opaco porque ela não tem
# semântica de rede no runtime. Este uso é a decisão final até uma
# lei de handle de usuário no compilador.

# Cria um buffer vazio com uma referência.
def buf_new() -> IO(Socket):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Adiciona bytes a um buffer em construção. O Bool `packed` lê palavras
# big-endian de quatro bytes por célula. O Bool falso lê um byte por
# célula. Retorna o mesmo handle.
def buf_push(
  buf: Socket,
  words: List<&2, U32>,
  len: U32,
  packed: Bool
) -> IO(Socket):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Retorna o handle e a contagem de bytes da visão.
def buf_len(buf: Socket) -> IO(Socket & U32):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Retorna o handle e uma slice sem cópia. A slice incrementa a
# contagem de referências do buffer.
def buf_slice(buf: Socket, off: U32, len: U32) -> IO(Socket & Socket):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Retorna o handle e o byte na posição. O byte não cria cópia.
def buf_peek(buf: Socket, off: U32) -> IO(Socket & U32):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Retorna o handle e uma lista de bytes da slice. A lista é uma cópia
# para o chamador. O buffer não muda.
def buf_read(buf: Socket, off: U32, len: U32) -> IO(Socket & List<&2, U32>):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Solta o handle. Se for a última referência, libera o buffer.
def buf_release(buf: Socket) -> IO(Unit):
  import "./effs/buffer.c"
  import "./effs/buffer.js"

# Retorna a contagem de buffers vivos. Um teste usa este valor.
def buf_live() -> IO(U32):
  import "./effs/buffer.c"
  import "./effs/buffer.js"
