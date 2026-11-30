# h1spec: a conformidade externa do H1

Data: 2026-11-30. Ferramenta: o prober `tests/conformance/h1spec.js`
(Node, só builtins, sem dependência). Servidor:
`examples/http1/stress_h1.bend` no binário nativo na porta 18961, TCP
claro, handler puro. O prober abre socket cru e afirma bytes do fio.

O prober segue o `h2spec` na arquitetura, na CLI e na organização. A
suíte tem grupos por área da RFC. Cada caso tem um número e uma regra.
O relatório tem uma linha por caso, o bloco `Failures:` e o resumo
final. A CLI aceita os seletores `http1`, `http1/2.1` e `http1/2.1/2`,
como o `h2spec` aceita `http2/6.3`.

## Como repetir

```sh
bash tests/conformance/h1spec.sh
```

O script constrói a fixture, a sobe, roda o prober e compara as falhas
com `tests/conformance/h1spec.expected`. Ele sai 0 quando nenhuma
falha nova aparece. Ele sai 1 quando uma falha não está na lista. Ele
sai 2 quando o Node falta, a porta está ocupada, o servidor não sobe ou
o servidor para no meio das três tentativas. `H1SPEC_PORT` troca a
porta.

Um recorte, e a lista dos casos:

```sh
node tests/conformance/h1spec.js -h 127.0.0.1 -p 18961 http1/2.1
node tests/conformance/h1spec.js -h 127.0.0.1 -p 18961 http1/2.1/2
node tests/conformance/h1spec.js --dryrun
```

O prober grava o relatório JUnit XML com `-j <arquivo>`. O gate lê
esse relatório, como o `h2spec.sh` lê o `-j` do `h2spec`.

## A saída

```
HTTP/1.1 Conformance Tests

  1. HTTP Message
    1.1. Start-Line
      ✔ 1: Valid request-line
      ✔ 2: Valid status-line
      ✔ 3: HTTP/1.0 request without Host
      × 4: HTTP/1.0 connection close
        -> RFC 9112 9.3: a 1.0 request without keep-alive closes the connection.
           Expected: connection closed after the answer
             Actual: connection stayed open
...
Failures:

  1. HTTP Message
    1.2. Headers
      × 4: Whitespace before the colon
        -> RFC 9112 5.1: the server MUST answer 400 to whitespace before a colon.
           Expected: status 400 and close
             Actual: status 200

Finished in 3.0215 seconds
24 tests, 22 passed, 0 skipped, 2 failed
```

## Os casos (24)

1. HTTP Message: 1.1 Start-Line (request-line válida, status-line
   válida, HTTP/1.0 sem Host, fecho da conexão 1.0); 1.2 Headers (Host
   ausente, repetido e vazio, espaço antes dos dois-pontos, teto de
   16 KiB com 431).
2. Message Framing: 2.1 Content-Length (eco, CL repetido, CL inválido,
   corpo incompleto, teto de 16 KiB com 413); 2.2 Transfer-Encoding
   (TE+CL, coding sem chunked final); 2.3 Chunked Coding (extensão de
   chunk, octeto após o terminador).
3. Connection Management: 3.1 persistência (reuso, `Connection:
   close`); 3.2 pipeline; 3.3 upgrade (101, upgrade após recusa).
4. Message Safety: 4.1 response splitting (500 sem vazar o campo).

O id é `http1/<seção>/<número>`. Cada caso declara `rfc` (a seção da
RFC), `req` (a regra, que sai no relatório de falha) e `want` (o valor
esperado).

## Medida

2026-11-30: 24 casos, 22 passam, 2 desvios conhecidos, 3,02 s. O gate
sai 0. O tempo vem do caso 1.1/4: ele espera o fecho da conexão e o
servidor não fecha.

## Desvios conhecidos

`http1/1.2/4` — RFC 9112 5.1: "A server MUST reject, with a response
status code of 400 (Bad Request), any received request message that
contains whitespace between a header field name and colon." O parser
de head aceita `x-pad : 1` e responde 200.

`http1/1.1/4` — RFC 9112 9.3: um pedido HTTP/1.0 sem `keep-alive` fecha
a conexão após a resposta. A lane serve um segundo pedido na mesma
conexão.

Os dois casos ficam no `expected` até o fix entrar. O fix não muda o
prober: o caso vira verde e a linha sai da lista.

## Comparação com o servidor do Node

```sh
bash tests/conformance/h1spec_compare.sh
```

O script sobe a fixture Bend e o servidor padrão do Node
(`tests/conformance/stress_h1_node.js`, `node:http`), roda o prober
contra os dois e imprime os casos em que a resposta difere.

```
case         bend   node
http1/1.1/4  FAIL   PASS
http1/1.2/2  PASS   FAIL
http1/1.2/3  PASS   FAIL
http1/1.2/4  FAIL   PASS
http1/2.1/5  PASS   FAIL

24 cases: bend 22 pass, node 21 pass, 5 differ
```

Leitura:

- `1.1/4` e `1.2/4` são os desvios do Bend (RFC 9112 9.3 e 5.1). O
  Node passa nos dois.
- `1.2/2` e `1.2/3`: o Node aceita dois Host e um Host vazio, e a RFC
  9112 3.2 exige 400 nos dois casos. O Bend passa.
- `2.1/5`: o teto de 16 KiB é política do Bend. O Node não tem teto e
  responde 200.
- O Host ausente (`1.2/1`) e o espaço antes dos dois-pontos (`1.2/4`)
  dão 400 no Node. O espaço confirma que o desvio é do Bend.
- Uma diferença não é falha. Ela mostra a escolha de um servidor. Um
  caso que falha nos dois aponta para o prober ou para a regra.

`H1SPEC_PORT` e `H1SPEC_NODE_PORT` trocam as portas. `H1SPEC_KEEP=1`
mantém a pasta de trabalho com os dois relatórios XML e os logs.

## Os arquivos

- `h1spec.js`: a CLI, o relatório de console e o relatório JUnit XML.
- `h1spec_suite.js`: a árvore de grupos e o texto de cada regra.
- `h1spec_cases.js`: os 24 corpos de caso e os leitores de head
  compartilhados.
- `h1spec_wire.js`: o socket cru, a leitura de head e corpo, e os
  parsers de linha.
- `h1spec.sh`: o gate (build, servidor, prober, diff com o `expected`).
- `h1spec.expected`: os desvios conhecidos, um id por linha.

## Decisões

- O id não cita a seção da RFC. O id antigo citava, e várias citações
  estavam erradas: a RFC 9112 não tem §5.5 nem §5.3, o upgrade é da RFC
  9110 §7.8 e o response splitting é da RFC 9112 §11.1. O campo `rfc`
  guarda a citação certa, em um lugar só.
- O relatório JUnit XML é o contrato com o gate. O texto muda livre, e
  o gate não depende do formato da linha. O `h2spec.sh` já usa esse
  contrato.
- O caso 2.1/2 fixa uma escolha. A RFC 9110 §8.6 permite rejeitar um
  Content-Length repetido, e a lane rejeita com 400.
