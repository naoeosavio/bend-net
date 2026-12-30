# Orçamento de desempenho do H2

Data: 2026-11-07. Box: AMD Ryzen 7 5800H, 8 núcleos, Linux. Compilador:
`bend` 2.0.27. Os números são a média de 5 execuções no mesmo box, em ms
por MiB, com o mínimo e o máximo medidos ao lado.

O orçamento é um teto, não uma meta. Ele fica em 2x `recv_turn` (169) e
2x `send_chunks` (173): 338 e 346 ms por MiB. O teste
`tests/io/http2_perf.bend` mede as formas `recv` e `send` e falha quando
uma passa do teto. Um box mais lento falha o teste de propósito: o portão
mostra o número novo em vez de esconder uma regressão.

## Os artefatos

Cada linha nomeia o artefato que a produziu. Sem isso o número não vale.

| Linha | Artefato | Medida |
|---|---|---|
| `send_take_drop` | `bend examples/httpx/bench_h2.bend` | 671 ms/MiB, -174 +229 |
| `send_chunks` | o mesmo | 173 ms/MiB, -41 +84 |
| `send_chunks_td` | o mesmo | 761 ms/MiB, -196 +169 |
| `strip_eager` | o mesmo | 57 ms/MiB, -12 +12 |
| `strip_lazy` | o mesmo | 22 ms/MiB, -1 +1 |
| `wu_each` | o mesmo | 0 ms/MiB |
| `wu_batch` | o mesmo | 0 ms/MiB |
| `probe_all` | o mesmo | 95 ms/MiB, -4 +4 |
| `probe_cap` | o mesmo | 2 ms/MiB |
| `write_walk` | o mesmo | 133 ms/MiB, -34 +42 |
| `write_len` | o mesmo | 44 ms/MiB, -3 +10 |
| `write_framed` | o mesmo | 68 ms/MiB, -25 +54 |
| `recv_turn` | o mesmo | 169 ms/MiB, -41 +38 |
| `recv` | `bend tests/io/http2_perf.bend` | 206 ms/MiB |
| `send` | o mesmo | 199 ms/MiB |

O `bench_h2` constrói o corpo fora do relógio e mede uma passada. O
`http2_perf` constrói o corpo fora do relógio e mede 64 `turn`s de 16384
bytes, ou um `x_chunks` de 64 pedaços. A diferença de cerca de 20% entre
`recv_turn` e `recv` é o laço e a soma de controle do teste.

## O que cada linha mede

- `send_take_drop`: `x_take32` mais `x_drop32` por virada de 16 KiB, o
  envio antes da task-067.
- `send_chunks`: o `x_chunks` entregue hoje, com o corte fora do relógio.
- `send_chunks_td`: o mesmo corte com `take32`/`drop32` dentro do relógio.
  Perdeu; fica como registro.
- `strip_eager`: `x_data_body` antes da task-068, com `x_len32` em todo
  payload.
- `strip_lazy`: o `x_data_body` entregue hoje, que só anda o payload
  quando o bit PADDED está ligado.
- `wu_each`: o crédito de recepção antes da task-063 fase 6b, dois frames
  por frame de DATA.
- `wu_batch`: o crédito entregue hoje, um passo por frame com descarga na
  metade da janela.
- `probe_all`: a pergunta de quadro único antes da task-068 fase 8.
- `probe_cap`: `x_len_upto` para em `x_max_send() + 1`.
- `write_walk`, `write_len`, `write_framed`: as três formas de escrever um
  frame de DATA.
- `recv_turn`: uma virada de recepção de um frame de DATA: montar, ler,
  fatiar, tirar o padding e rotear.
- `recv` e `send`: as duas formas que o teste do portão mede, com a soma
  de controle dentro do relógio.

## O uso

O H2 deste módulo é plano de controle, não CDN. Ele serve cabeçalhos,
streams curtos, negociação e caminhos de controle com dezenas de KB. Um
corpo grande passa pelo lane de stream, que segura um pedaço por vez.
Para corpo grande o node é cerca de 10x mais rápido, e a task-063 mede
isso.

O número que importa para o porteiro é a virada de recepção e o corte do
envio, porque os dois rodam por frame. Um frame de 16384 bytes custa 169 /
64 = 2,6 ms por MiB dividido em 16 KiB. Um pedido de controle de 4 KiB
custa menos de 1 ms.

Em 2026-11-11, task-079 leu o cabeçalho de 9 octetos em um `match` e o
`recv` do `http2_perf` deu 169 ms e 179 ms por MiB. O `send` deu 265 ms
e 266 ms. Numa terceira passagem, o `recv` deu 195 ms e o `send` deu
244 ms. Todos ficam abaixo do teto de 338 ms e de 346 ms.

## O pente fino do H1 (2026-12-02)

Data: 2026-12-02. Box: AMD Ryzen 7 5800H, 8 núcleos, Linux. Compilador:
`bend` 2.0.40. O artefato é `.scratch/h1bench.bend`, um bench local. Ele
não entra no portão. Cada linha é a média de uma execução com o relógio
em volta da folha pura; a soma de controle roda dentro do laço.

| Linha | Antes | Depois | Ganho |
|---|---|---|---|
| `eq_ci`, 200k compares | 1861 ms | 943 ms | 2,0x |
| `parse_hs`, 20k heads de 11 campos | 5867 ms | 4350 ms | 1,35x |
| `head_fold`, 100k heads | 5239 ms | 3956 ms | 1,32x |
| `status_of`, 20k respostas | 2633 ms | 1991 ms | 1,32x |
| `render_req`, corpo de 2 MiB | 3742 ms | 1033 ms | 3,6x |
| `show_resp`, corpo de 2 MiB | 3024 ms | 1079 ms | 2,8x |
| `chunk_step`, chunk de 16 KiB | 620 ms | 537 ms | 1,15x |

O pico de RSS do bench caiu de 4,49 GB para 2,84 GB (-37%). O `test.bend`
roda com 25 linhas, exit 0, 36,6 s e pico de 1,9 GB.

A regra que o render segue agora: `x_cat(x_rev_push(body, E))` é igual a
`x_cat.go(E, body)`. A segunda forma anda o prefixo `E` uma vez e usa o
corpo como a cauda partilhada. O corpo não é copiado. Só o comprimento
continua a ser um walk, porque o `Content-Length` vem antes do corpo.

O `client.head` faz o parse estrito do head só quando o status é 1xx. O
caminho comum lê a linha de status com `status_of` e deixa o parse
completo para a fase 4. O `loop.client` conta cada chunk uma vez. O estado
0 do `chunk_step` re-despacha os 21 dígitos hex para o estado 7; a mesma
gramática, menos 42 linhas.

## O pente fino da task-103 (2026-12-22)

Data: 2026-12-22. Box: AMD Ryzen 7 5800H, 8 núcleos, Linux. Compilador:
`bend` 2.0.27. As medidas usam o mesmo programa de banco antes e depois.
O banco de nove cenários é o da task-099. O tempo de parede e o RSS vêm
de `/usr/bin/time -f '%e %M'`. Cada ponto é a mediana de três execuções
intercaladas. A vazão usa `536 870 912` bits por corpo de 64 MiB.

| Cenário | Base | Depois | Δ tempo |
|---|---|---|---|
| s1 download stream CL | 2,16 s / 6,4 MiB / 248,6 Mbit/s | 2,15 s / 6,4 MiB / 249,7 Mbit/s | -0,5% |
| s2 download stream CL packed | 0,93 s / 6,4 MiB / 577,3 Mbit/s | 0,95 s / 6,3 MiB / 565,1 Mbit/s | +2,2% |
| s3 upload stream CL | 2,63 s / 6,6 MiB / 204,1 Mbit/s | 2,62 s / 6,5 MiB / 204,9 Mbit/s | -0,4% |
| s4 upload stream CL packed | 1,41 s / 6,5 MiB / 380,8 Mbit/s | 1,42 s / 6,5 MiB / 378,1 Mbit/s | +0,7% |
| s5 download stream chunked | 2,38 s / 8,6 MiB / 225,6 Mbit/s | 2,37 s / 8,6 MiB / 226,5 Mbit/s | -0,4% |
| s6 download fetch_bytes | 2,50 s / 1544,5 MiB / 214,7 Mbit/s | 2,30 s / 1544,6 MiB / 233,4 Mbit/s | -8,0% |
| s7 upload server.on | 1,51 s / 392,6 MiB / 355,5 Mbit/s | 1,51 s / 392,5 MiB / 355,5 Mbit/s | 0,0% |
| s8 upload buf_once CL | 1,70 s / 68,2 MiB / 315,8 Mbit/s | 1,55 s / 68,3 MiB / 346,4 Mbit/s | -8,8% |
| s9 upload buf_once chunked | 2,18 s / 70,9 MiB / 246,3 Mbit/s | 1,84 s / 70,9 MiB / 291,8 Mbit/s | -15,6% |

O `s6`, o `s8` e o `s9` melhoram o tempo. O RSS fica na mesma faixa.
Os outros cenários ficam dentro do ruído. O `s9` vence porque a folha
parcial deixa de copiar o bloco antes de entregar o buffer.

Os microbancos usam a mesma fonte e o mesmo checksum nos dois lados:

| Linha | Antes | Depois | Ganho | RSS |
|---|---|---|---|---|
| Achatar 16 MiB com `whole=True` | 274 ms / 489,8 Mbit/s | 185 ms / 725,5 Mbit/s | 1,48x | 401 MiB |
| Render de 100k headers | 0,58 s / 273,1 Mbit/s | 0,27 s / 586,7 Mbit/s | 2,15x | 26,6 MiB |
| `parse_hs`, 2000 heads | 42 ms / 131,8 Mbit/s | 19 ms / 291,4 Mbit/s | 2,21x | 4,1 MiB |
| `eq_ci`, 200k compares | 5 ms | 4 ms | 1,2x | 4,1 MiB |

O `whole` passa de `H1Got` para a folha. A folha inteira usa a lista
direta; a folha parcial mantém o `x_take32` porque o buffer nativo anda
a cauda depois de `len` bytes. O render usa `x_str_rev_push` e monta
o head com um `x_cat.go` final. O parse usa `String.trim_start` e um
teste de nome sem alocação. O `field_scan` para no primeiro dois-pontos.
O `x_eq_ci` para no primeiro caractere diferente.

O `test.bend` não importa `lib/`. A rodada antes deu 32,39 s e 2.013,7
MiB. A rodada depois deu 29,62 s e 1.811,6 MiB. A diferença é ruído do
host, porque o código medido é o mesmo. O `test.bend` fica como a base
de forma e de padrões, não como prova do ganho.

## O que o H1 ensinou ao H2 (2026-12-29)

Data: 2026-12-29. Box: AMD Ryzen 7 5800H, 16 CPUs, Linux.
Compilador: `bend` 2.0.27 (`bend <arquivo> -o <binário>`). A base é o
HEAD `abed5de6`, antes desta task.

Os microbancos estão em `.scratch/task-111/`. O tempo de parede e o pico
de RSS vêm de `/usr/bin/time -f '%e %M'`. A vazão usa
`134 217 728` bits por corpo de 16 MiB. Cada valor é a mediana de três
rodadas intercaladas.

| Medida | Base | Depois | Ganho |
|---|---|---|---|
| `x_huff_decode`, 20 blocos de 3500 bytes | 45 ms | 9 ms | 5,0x |
| `x_parse` + `x_frame_of`, 20 frames de 16 KiB | 5 ms | 2 ms | 2,5x |
| `bench_h2` `recv_turn` | 11 ms | 8 ms | -27% |
| `http2_perf` `recv`, binário compilado | 37 ms/MiB | 30 ms/MiB | -19% |
| `http2_perf` `send`, binário compilado | 33 ms/MiB | 33 ms/MiB | ruído |
| Upload 16 MiB, handler lê `body_len` | 3,02 s / 800 900 KB / 44,4 Mbit/s | 1,60 s / 407 588 KB / 83,9 Mbit/s | -47% tempo / -49% RSS |
| Download 16 MiB, handler monta o corpo | 2,71 s / 800 860 KB / 49,5 Mbit/s | 2,25 s / 801 224 KB / 59,7 Mbit/s | -17% tempo / RSS igual |

O upload mede `HTTP2.server.once` com `HTTP2.client.once_insecure`.
O handler lê `HTTP.body_len`, então ele não achata o corpo. O download
mede o mesmo par com uma resposta de 16 MiB.
O upload com um handler que chama `HTTP.body_bytes` também melhorou:
2,71 s e 800 864 KB, contra 3,02 s da base.

As mudanças principais são:

- A recepção lê o cabeçalho de 9 octetos em um `match`. O caminho de IO
  usa `x_read_step`, que constrói `HTTP.Frame` direto sem `UnitOut` nem
  uma segunda leitura por `x_frame_of`. Um frame que chega sozinho
  compartilha o buffer, sem cópia.
- O corpo dos slots vira uma rope de `HTTP.Bytes`. Cada DATA entra como
  uma folha sem cópia. O handler recebe `HTTP.Body` com a contagem exata,
  sem achatar o corpo antes do uso.
- O decoder Huffman lê os bits direto dos octetos, sem a lista expandida
  de 8 bits por octeto.
- A validação e a limpeza do cabeçalho de pedido fazem uma passada só.
- O servidor em stream chama o handler uma vez por evento.
- O envio leva o comprimento de cada pedaço no `CChunk`, sem `x_len32`
  a cada 16 KiB.

Os testes `tests/http2/frames.bend`, `dispatch.bend`, `hpack_decode.bend`,
`hpack_tables.bend`, `server_forms.bend`, `body_data_order.bend`,
`send_path.bend`, `send_pump.bend`, `clist.bend`, `batches.bend`,
`big_lists.bend`, `client_multi.bend`, `stream_lanes.bend` e
`trailers.bend` passam antes e depois.
