# h1spec: a conformidade externa do H1

Data: 2026-11-30. Ferramenta: o prober `tests/conformance/h1spec.js`
(Node, só builtins, sem dependência). Servidor:
`examples/http1/stress_h1.bend` no binário nativo na porta 18961, TCP
claro, handler puro. O prober abre socket cru e afirma bytes do fio.

## Como repetir

```sh
bash tests/conformance/h1spec.sh
```

O script constrói a fixture, a sobe, roda o prober e compara as falhas
com `tests/conformance/h1spec.expected`. Ele sai 0 quando nenhuma
falha nova aparece. Ele sai 1 quando uma falha não está na lista. Ele
sai 2 quando o Node falta, a porta está ocupada, o servidor não sobe ou
o servidor para no meio das três tentativas. `H1SPEC_PORT` troca a
porta. Um caso que passa hoje imprime "now passing" e não falha.

Um caso sozinho (sonda de liveness do gate, debug):

```sh
node tests/conformance/h1spec.js 127.0.0.1 18961 h1/9112-2.2-sanity-get
```

## Os casos (21)

Regras de head (RFC 9112 §2.2/3.2/5.5/6.1/6.3, RFC 9110 §7.2):
sanity GET, reuso em keep-alive, `Connection: close`, Host ausente,
duplicado e vazio, HTTP/1.0 sem Host, TE+CL, TE gzip, CL duplicado, CL
negativo, head de 17 KB (431).

Corpo (RFC 9112 §5.3/6.3/7.1): eco com Content-Length, chunked com
extensão, byte após o terminador (400 sem 200 antes), EOF no meio do
corpo (400), corpo de 17 KB (413), dois POSTs em um write (pipeline em
ordem).

101: upgrade com resto (101 mais eco do resto), recusa com rejoin
(200 e depois 101 no mesmo socket), 101 com split (500 sem vazar).

## Medida

2026-11-30, 21/21 em uma passagem, zero desvio. O `expected` está
vazio. A passagem leva segundos em máquina sem carga.
