# H1 internals — comments moved from lib/http1.bend

> Text preserved in original order. The code lives in lib/http1.bend.

```
# HTTP1: the HTTP/1.1 module. It owns the wire: the request render, the
# head and body parsers, the reason-phrase table and the chunked codec.
# Three loops carry the lanes (TASK-085). loop.server serves stream
# events with the app-owned accumulator. loop.collect collects one
# whole request and answers it once with the IO handler, keeping the
# keep-alive. loop.client reads the answer events and counts them. The
# 101 lane collects one whole request on loop.open and gates on 101.
# On the client side, the client.open.exch ladder answers.
#
# It owns its transports on the named entries (TASK-081 Phase 3, user
# decision). The client dials: client.connect is the TCP dial,
# client.connect_secure the verified-TLS dial and
# client.connect_insecure the no-verify-TLS dial. The server accepts:
# server.accept is the TCP accept and server.accept_secure the TLS
# accept with the certificate and key it serves. Every entry owns a
# _secure twin, and the client owns the _insecure twins; the server
# has none, because it serves a certificate and verifies no chain.
# The .conn arms keep the three templates plus the dialed or accepted
# socket, so a caller that owns its transport drives the same core.
# The core (./http.bend) owns the types and the shared leaves.
#
# The convenience layer (TASK-083) rides the named entries: fetch* reads
# the URL with the core reader and the scheme picks the transport; the
# _insecure marker only turns the chain check off. request* is the TLS
# pair with the core 400 gate before the dial.
#
# Callee above caller; match scrutinees are params or pattern-bound vars;
# self-recursion only, and @unsafe keeps the fuel-bounded loops.
#
# Import as: import ./http1.bend as HTTP1 (from lib).
# H1 lane, ported patterns (Phase 11): the old lib/http.bend was the base
# that worked, so its shapes came over verbatim (window scan, recurse-in-args
# with match-result-as-param, fuel loops) — but speaking Request/Response/Hdr
# natively, so no pairs converters and no encode/decode layer are needed.
# Subset, fail-closed: client and server decode Transfer-Encoding: chunked
# since TASK-033 (x_h1.chunk_step below); a malformed chunked body is 400 on
# both ends, and everything the decoder refuses stays refused. The client
# still requires Content-Length when the head is not chunked (missing →502,
# never hangs on keep-alive); the server treats a missing CL as an empty
# body. Keep-alive on both ends since TASK-027: the server answers
# and loops back to read (loop.server phase 8), the client reuses the
# socket for N requests in order (client.on over loop.client).
# Closing is by "connection: close", EOF, or a terminal 413/502/400; no
# Connection header is ever emitted, so the one-shot bytes are unchanged.
# ---------------------------------------------------------------------
# ASCII case fold, no allocation. HTTP field names and connection
# options are tokens, so a char-by-char fold is enough; the old body
# allocated two lowercased copies on every compare.
# The literal form: want is always a lowercase constant, so only the
# peer side folds. An OR-with-32 fold would be wrong here: it maps CR
# onto '-', so "Content\r-Length" would match the CL rule.
# Render safety of a header FIELD (TASK-030): render_hs.go writes
# "name: value\r\n" verbatim, so a CR/LF/NUL inside either half ends the
# field early and the rest is read as headers the caller never asked for —
# request splitting on the client render, response splitting on the server
# render, one predicate for both. bad_char is the same check the request
# line already applied to method/path/host. Note the parser cannot be the
# source: it cuts the head on CRLF, so a parsed value never carries one —
# the source is text the app built itself (a decoded query/path echoed
# into a response header is the classic case).
# Everything the request line and the header block render, in one place:
# the same expression was copied inline in x_h1.render_req and
# client.open.fit, and neither copy looked at hs.
# A connection option: one item of the comma list (RFC 9110 7.6.1
# #connection-option). Whitespace around items is insignificant, and
# the match is case-insensitive like the field name check.
# Keep-alive policy: the H1 server closes only when the request says so.
# "connection: close" is one signal -- any item of the option list --
# and HTTP/1.1 keeps the connection alive by default. The client codec
# never renders the header (x_h1.forbidden skips it), so a peer that
# sends it means it. One fold serves close, keep-alive and the
# handler-vote check: only the wanted item differs.
# Strict arguments: opt_has split and trimmed every header value
# before the name was known. The gate keeps that work for the one
# field the rule reads.
# Compatível com os testes: mesmo predicado do conn_has.
# The version of a parsed head: False on a refused head (the lane
# closes there anyway, so the value never decides).
# Keep-alive policy with the version in: 1.1 stays open unless the
# request says close; 1.0 closes unless the request says keep-alive
# (RFC 9112 9.3). A refused head never reaches this leaf.
# The handler's vote: an explicit "Connection: close" on the answer
# forces the lane shut, like the request option does. Whoever sends
# close must close after it (RFC 9112 9.6), so the lane honors the app
# instead of stripping it — the node:http lane does the same.
# A closing answer carries "Connection: close" (RFC 9112 9.6,
# SHOULD). It rides in front: field order is insignificant, and a
# handler-set Connection line can only extend the option list the
# lane already parses as a list.
# The render walk is the concat_th shape of the bench: each header's
# bytes drain onto the reversed accumulator in one pass, and the
# caller finishes with a single x_cat. Base's List.append here was
# quadratic (it re-walked the accumulated head per header) and not
# tail-recursive -- it faulted near 32k cells, so a handler answering
# ~40 KB of headers killed the server on its own answer.
# Upgrade renders keep `connection`/`upgrade` (the handshake's own headers):
# forbidden() still drops the rest. A closing answer keeps a
# `connection: close` line so the SHOULD of RFC 9112 9.6 reaches the
# wire; any other connection value stays dropped. Case-insensitive
# like the parse side.
# The rev answer: the seed first, then each header, so one x_cat gives
# the seed followed by the headers in order.
# An upgrade handshake carries no body framing: with upgrade=True an empty
# body renders no Content-Length at all (a 101 must not claim one); any
# non-empty body still counts exactly as before.
# hs is + here (and only here): the header block is read twice, once by
# bad_req and once by the render below.
# Responses render with upgrade=False: a normal answer drops the
# connection/upgrade fields the codec forbids. The 101 head keeps them
# (show_resp_head below).
# The 101 head: status line + the handler's headers (Upgrade/Connection
# kept via upgrade=True) + blank line. No Content-Length, no body — a 101
# carries neither by definition, and show_resp would inject Length: 0.
# A HEAD answer carries the headers of the GET answer and no body. The
# length is passed in, because the body is not rendered: show_resp
# would inject the length of a body it also sends.
# Blank-line cut over bytes (window 218762506 = \r\n\r\n, the window the
# retired H1 module's bs_head used; the discriminant rides a param, never
# a match on computed). Triple (head, rest, found) with thin projections.
# ---------------------------------------------------------------------
      # found is carried out of the Nil arm: the boundary can land exactly
      # at the end of the buffer (a GET with no body, a bodyless response),
      # and dropping the flag here made the H1 head loop read forever
      # (TASK-026 Phase 7b, found by tests/io/httpx_plain_h1).
# Boundary probe without the rebuild (TASK-040, from test.bend's finding
# that the pair costs nothing and the rebuild costs everything): the head
# loops only ask whether the blank line arrived, and x_h1.split answers
# that at the price of building the reversed head on the way. Same walk
# and same window as split.go, so x_h1.split.test(bs) equals
# x_h1.split_found(x_h1.split(bs)) on every input.
# The line split of a head as one tail walk over the bytes (TASK-081
# Phase 4.5): Base's String.split is not tail-recursive and its depth
# is the length of the string, so a 64 KiB head would fault inside
# String.lines. Same list on every input: the bytes are one char each,
# and a line ends at byte 10.
# Caracter válido de método (RFC 9110 5.6.2 tchar).
# ---------------------------------------------------------------------
# Alvo da RFC 9112 3.2: origem, absoluto, autoridade e asterisco.
# ---------------------------------------------------------------------
# Versão: 1.0 e 1.1 passam, outro HTTP vira 505 (RFC 9112 2.5).
# ---------------------------------------------------------------------
# Request line: exactly 3 tokens; validity folds version + target +
# bad chars into one Bool carried as param (head_act discipline).
# ---------------------------------------------------------------------
# The request line as the server needs it: the ReqHead the handler sees
# plus the HTTP/1.1 flag the Host rule keys on (RFC 9112 section 3.2 asks
# for 400 on a missing Host for HTTP/1.1 requests only). Same tokenizer,
# same validation; only the version, which the parse used to drop, rides
# out beside the head. The version token still carries the CR of its line
# (String.lines cuts on \n only; x_h1.parse_hs trims it off every header
# line for the same reason), so String.trim runs before the compare:
# without it the flag is False for every peer and the Host rule never
# fires.
# Linha ruim sem versão HTTP vira 400, HTTP fora de 1.0 e 1.1 vira 505.
# ---------------------------------------------------------------------
# Status line: version + numeric code (Maybe.default; no partial line
# escapes).
# ---------------------------------------------------------------------
# Header lines: blank (\r, post-lines-split) ends; colon-less fails.
# The fold is the fdel_go shape: the combiner never recurses.
# ---------------------------------------------------------------------
# Acha o primeiro ':' de uma passada tail. Devolve (achou, índice).
# ---------------------------------------------------------------------
# parse_hs as a tail fold with a combiner (TASK-081 Phase 4.5, the
# fdel_go shape): the recursion used to ride the parse_hdr argument,
# depth = the number of lines, and a 64 KiB head may carry twenty
# thousand of them. The combiner is a leaf that never recurses; it
# folds one line into the phase pair -- 0 still folding, 1 blank
# stopped, 2 failed -- and the final leaf turns the pair into the same
# answers as the parse_hdr chain: a blank line ends the fold and the
# headers before it survive (the old Done{Nil} was the base of the
# wrapping arms, not a discard), a line without a colon fails with
# the same (400, "bad header"), the good lines keep their order.
# The field-name gate (RFC 9112 5.1): no whitespace around the name.
# The line is already trimmed, so a name that differs from its trim
# carried a space before the colon (or inside it): that is a 400, not
# a junk header no lookup ever matches.
# Framing queries (folds with combiner, fdel_go shape) + no_body.
# ---------------------------------------------------------------------
# O último coding do TE deve ser chunked (RFC 9112 6.1).
# ---------------------------------------------------------------------
# Request-head validation (RFC 9112 sections 3.2 and 6.3, TASK-042 phase 6)
# ------------------------------------------------------------------------
# What the H1 server refuses with a 400 before it reads a single body byte.
# The framing pair is the request-smuggling shape: a Transfer-Encoding next
# to a Content-Length (a proxy in front may pick the other framing and the
# two peers disagree on where the body ends), two Content-Length fields,
# and a Content-Length that is not a plain decimal ("-1", "5x", "" all read
# as 0 through U32.read, which is a body of a different length than the
# sender meant). The Host rules are the RFC 9112 section 3.2 ones: more than
# one Host field or an empty one is 400 for any version, and a missing Host
# is 400 for an HTTP/1.1 request only (a 1.0 request may omit it).
# A Transfer-Encoding the server cannot frame (anything but chunked): RFC
# 9112 section 6.3 says the body length cannot be determined reliably, so
# the answer is 400 and the connection ends.
# Só valida o valor quando o nome é o da regra: o match não
# avalia o braço que não casa, então headers comuns não pagam
# o walk do valor.
# ---------------------------------------------------------------------
# Uma passada nos campos: CL ruim?, quantos CL, tem TE, todo TE
# termina em chunked?, quantos Host, Host vazio?, valor do último
# CL. O head_err_go decide com a mesma precedência de antes.
# ---------------------------------------------------------------------
# The head validation code: 400 for a head the server must not serve
# (RFC 9112 sections 3.2/6.3), 0 when it is clean. The first rule that fires
# wins, so a request with two problems reports the framing one. The bools
# ride in as parameters because a match cannot scrutinize a call.
# Código, chunked e length juntos, de uma passada só. As fases
# que precisam dos três chamam este run em vez de andarem a
# lista três vezes.
# A terminal code the peer must see before the connection ends: 400..599 is
# a status this server renders, 0 ("close") and the 6xx transport codes
# (TLS/DNS) are not. One rule for the three H1 server lanes.
# The server's head cap: 16384 bytes, the default node uses
# (--max-http-header-size) and the value tests/io/httpx_h1_hardening.bend
# pins. The read fuel (64 turns) stays as the slow-drip backstop; both
# answer 431.
# The server's body cap: 2 MiB, the same count the Bytes/Json
# extractors of axum and the Json extractor of actix-web use
# (2_097_152). Past it the lane answers 413 and closes.
# The body fuel: 128 turns of 16 KiB cover 2 MiB, plus 8 turns of
# headroom for the head turns, which share the same counter.
# The two values the accumulate step feeds the next turn when the head is
# past the cap: phase 0 (whose fuel floor answers 431) with no fuel left.
# The client's head budget (TASK-081 Phase 4.5): 64 KiB, the block
# budget the H2 module already enforces on its own client. The RFC sets
# no predefined limit (RFC 9110 section 5.4); the defaults around the
# field: node 16 KiB on both ends, Chrome 256 KiB on responses, the
# CDN fronts 8 KiB. The read accumulates tail-safe, so the budget is a
# policy choice, not a stack margin; the per-line gate below keeps
# every Base walk on one line under the machine-stack ceiling.
# The per-line gate (TASK-081 Phase 4.5): Base's String.length is not
# tail-recursive either, and one long line would fault every Base walk
# on it (String.split on ':' or ' ', the length of the name). Each
# line keeps the 16 KiB house budget -- nginx and Apache cap a line at
# 8 KiB, so no mainstream server sends one near it -- while the whole
# head may be 64 KiB. A line past the budget fails closed with 400.
# One carrier for the three framing answers above (same shape as
# CT.BodyFrame): length-delimited, chunked, or absent. Reuse: the folds
# own the rules, so the lanes stop threading three params for one
# decision; the single-pass fold is future work if ever measured.
# A handler may declare the length of the GET answer; use it and skip
# the body walk. Without it, count the body once. The header is dropped
# by render_hs, so the value rides out through show_resp_head_len.
# Chunked (RFC 9112 section 7.1.1): one grammar, one machine.
# ----------------------------------------------------------
# x_h1.chunk_step eats whatever the buffer holds and answers this file's
# own UnitOut (Got / NeedMore / End / Bad) beside its ChunkSt, so a body
# can arrive in pieces. Ported from lib/web/http/main.bend's h1_chunk_step
# -- same states, same answers, same two load-bearing arms (a trailing CR
# is NeedMore and never Bad, and it rides back in the outcome's rest
# unconsumed) -- because this file's isolation build may not import that
# module (Base + http.bend only, see the header). What the grammar
# accepts: a hex size line (either case, with an optional chunk
# extension), the CRLF, that many bytes and the CRLF after them, then "0"
# and the trailer-free CRLF. A trailer section is refused with 400, the
# answer lib/web/http/main.bend gives too (tests/http/h1_stream.bend s10
# and f4): a trailer is not chunked data, and reading it as if it were is
# the fail-open shape this lane exists to avoid.
#
# The body is copied in BLOCKS, never byte by byte: the data state takes
# min(rem, len(bs)) bytes with one slice and leaves the tail, so a whole
# 16 KiB recv costs one arm. Measured on a synthetic 1,1 MB body (64
# chunks of 16 KiB, whole-buffer fold, CPU time of one program): 6,3 s
# for this step fold against 6,9 s for the retired byte-at-a-time
# unchunk. The decisive win is not that margin but the shape: the byte
# machine can only answer "the whole body is here" (it has no NeedMore),
# so an IO lane would have to re-decode the growing buffer on every recv,
# while the step resumes from its own state and lets the lanes below
# consume a recv per arm.
# A fresh decoder: at a size line, nothing owed, no size, no partial chunk.
# The chunk's bytes out of the fragment stack the data state fills (newest
# read first, each fragment already in order). One fragment -- the whole
# chunk in one buffer, the common case -- comes back as it is, no copy.
# The two numbers the data state cannot decide by matching -- the state to
# continue in (3 when the read ended exactly on the chunk, 2 when more is
# owed) and what is left of rem -- computed here because a match cannot
# scrutinize a computed value: the decision has to arrive as a field the
# next iteration matches. The subtraction is guarded by the comparison
# that picks the state, so it never underflows.
# Before size * 16 + d, a size past 0x0FFFFFFF would wrap U32. The
# state moves to 9, whose only answer is 400. Leading zeros keep the
# size at 0, so any number of them is accepted; overflow is the only
# refusal.
# One step of the grammar. Self-recursive (@unsafe) with one call per arm
# and a buffer that shrinks on each, so a whole body parses in linear time
# with no fuel. A Nil in the middle of a chunk is NeedMore -- the buffer
# ran out, the state comes back untouched and the caller reads more --
# while a byte the grammar does not allow is Bad. acc is Nil at every
# chunk boundary, so the two size states clear it.
                  # The data phase in one arm: have is min(rem, len(bs)),
                  # counted only up to rem, so the take is the chunk's own
                  # slice and the read goes onto the fragment stack with
                  # one cons. The decision "was that the whole chunk?"
                  # rides as the STATE NUMBER (3 whole, 2 partial): the
                  # next iteration matches the field, which is what makes
                  # this legal Bend and not a special case. The partial
                  # read's buffer ends at or before the chunk, so its rest
                  # is Nil and state 2 answers NeedMore.
# The client's chunked body reader: the same phase+fuel shape as
# client.bd, except the length is not known up front -- the step decides.
# Got adds the chunk to a reversed body and keeps stepping, NeedMore spends
# one recv (fuel), Bad is 400 and End is the answer. The lookahead's fin is
# NOT the finish line: only End is, so "1\r\nA\r\n\r\n" (a bare empty line
# standing in for the last-chunk, which the lookahead reads as "last")
# stays 400 here, exactly like both whole-buffer decoders. The bare codes
# are the lane's own: 413 is the fuel floor client.bd uses, 400 on EOF is
# its "eof" too.
#
# Phase 1 exists for the same reason client.bd has one: the recv result is
# a computed pair and a match cannot scrutinize a computed value, so it
# travels here as a parameter. The pending state rides in the pair parameter
# as well -- phase 0 hands it chunk_step(st2, Nil{}), which always answers
# NeedMore and consumes no byte -- because that state is all phase 1 needs
# once the new bytes are appended to the buffer.
# H1 client exchange (fallback lane): render, send, head/body fuel loops.
# The one-shot close wrapper lives in the fold over loop.client now
# (TASK-081 Phase 3); the send ladder and the read chain below stay,
# because the open lane (Phase 4) and the direct tests drive them.
# Matches go forward in param order per branch (checker rule).
# Transport is three templates (~recv/~send/~close), instantiated per
# lane at the public entries: TLS (tls_recv/send_bytes + tls_close) or
# TCP (TCP.recv/send_bytes + Socket.close). The grammar is identical —
# that is what let the x_h1p.* mirror die in Phase 1.
#
# The content-length body rides REVERSED (x_rev_push), like the chunked
# lane below: per recv the work stays O(chunk) and the un-reverse happens
# once with x_cat at the answer. Appending each part onto a growing body
# (List.append(rest, part) + x_has_at_least) was O(n) per recv AND
# linear-recursive, which overflowed the interp machine stack past ~48 KB
# (same hazard x_rev_push's header documents for the H2 lane). `need` is
# the count still missing, so the completion test is a match on a U32
# param instead of a re-walk of the buffer.
# ---------------------------------------------------------------------
              # TASK-085: the leftover rides out. The keep-alive batch
              # re-seeds the next exchange with the bytes past this body,
              # so a peer that pipelines two answers loses none.
# The nbody=False arm of hd2: a body to read, or the 502 of an upgrade
# without 101. The decision needs its own def, because Bend refuses a match
# inside two match arms.
# The chain serves the plain lane and the upgrade lane. The flag upg turns
# the nbody=False arm into Fail 502 "upgrade without 101" (fail-closed:
# a 101 carries no body by definition). The plain entries drop the rest of
# the triple, the upgrade entries keep it (client.open; the wsm calls
# client.open.exch, TASK-082 migrated the name).
# The nbody=False arm of hd2: a body to read, or the 502 of an upgrade
# without 101. The decision needs its own def, because Bend refuses a match
# inside two match arms.
# got B (TASK-040): the split triple arrives as a parameter — a computed
# triple cannot be scrutinized (E1), a parameter can (E2) — so head-lines
# and rest come out of ONE x_h1.split traversal. Was split_head(split(acc2))
# plus split_rest(split(acc2)): two walks and two reverses per head.
# The line gate answers before any Base walk on a line: a too-long
# line fails closed here, the same 400 on both client lanes.
# Status code of the head sitting in acc (0 when the status line does not
# parse). The 1xx check runs before the head is turned into a response, so
# it reads the code out of the same split/parse the answer path uses
# (TASK-042 phase 4).
# The interim check reads only the status line. A head the line gate
# refuses answers 0 (not interim); the parse of the same head then
# answers the 400 of the gate.
# 1xx is an interim status (RFC 9110 section 15.2): any number of them may
# precede the final response — 100 Continue (Expect), 103 Early Hints
# (node's writeEarlyHints, CDNs) — so the head is discarded and the next
# one parsed out of the bytes already read. 101 Switching Protocols is the
# upgrade answer: a final head for the caller, never interim here.
              # TASK-081 Phase 4.5: the turn builds the in-order buffer
              # with the three tail passes of the core (x_cat, x_rev_push,
              # x_cat). Base's List.append is not tail-recursive and
              # faults near 32k cells, and the client head may be 64 KiB
              # now. Past the budget the read routes to the empty-fuel
              # arm, whose 413 is the client's ceiling code; the client
              # never answers 431.
# The handshake exchange: the same 400/413 gates as the plain lane (the
# render refuses a bad request before any byte leaves) but rendered with
# upgrade=True and answered by the client.open
# ladder, so the socket comes back live with the bytes past the head. Not
# closing is the caller's job — that is the whole point of the triple.
# hs is + for the same reason as x_h1.render_req: bad_req and the render
# both read the header block.
# The exchange of the open family: the handshake on a socket the caller
# owns. The wsm dials itself and reaches this core through the alias
# below; the named vectors dial and wrap it.
# H1 client body framing (Phase 6; TASK-081 Phase 3 rides it): the
# StreamEv/StreamOut lane of the client, the H1 sibling of the H2 sdrop
# lane in ./http2.bend. The H1 answer to Cancel is Fail (8, "cancelled")
# plus the entry's close — there is no RST_STREAM on this lane. The
# counts (total bytes, chunks delivered) are the same pair shape the H2
# lane reports as (total, fins). The framing cut below is shared with
# the upload lane (frame.next), so both sides cut one body one
# way.
# ---------------------------------------------------------------------
# Field projections: Bend has no field access, so a loop carrying a
# BodyFrame reads the three framing answers back through these.
# Length-delimited cut answering this file's own UnitOut, the same
# vocabulary the chunked step speaks: Got carries the next piece with
# its last-chunk flag and what is left, NeedMore carries the buffer back
# for one more read, End is unused here (a spent length is a caller bug),
# Bad is the overspent length the whole-buffer lane refuses too.
# The fin cut is the answer, empty chunk or not: a satisfied need must
# not ask for more (a keep-alive peer blocks that recv forever,
# TASK-082 found it on a 500 with Content-Length: 0). Only a starved
# unfinished cut asks for more.
# Um passe: corta até need bytes do pending, conta e devolve o
# resto. Substitui take32 + len + drop (4 passes) por walk + cat.
# ---------------------------------------------------------------------
# The next chunk, whichever framing the head declared. One call so the
# loops never match the framing and the answer at once: a chunked body
# goes to the incremental step (which keeps its own state across reads)
# and a length-delimited one to the cut above (whose state is the seen
# count the caller already carries).
# What the head answer means to this loop: 0 go read the body, 2 report
# what was counted and close, 3 close and report (8, "cancelled").
# Asking for more on a message with no body is a finish, not a close:
# the client has nothing left to read.
# What one body chunk answer means: 0 keep going, 2 done and report,
# 3 cancelled. Continue past the last chunk is done — there is no next
# chunk.
# Close and report. Every exit goes through close, so no path leaks.
# The response head, parsed. The bytes that arrived with the head seed
# the pending buffer in phase 3, the same way the one-shot lane does.
# The line gate answers before any Base walk on a line (the stream
# lane's parse): a too-long line fails closed with the same 400.
# True when the head parses clean AND its code is interim (RFC 9110
# section 15.2): a malformed interim head is NOT dropped — it reaches
# the parse path and answers its own 400, the verdict the fold gave.
# Fast path: a final response is not 1xx, so the strict full parse
# waits for the rare interim head. status_of reads only the status
# line; the phase-4 answer parse stays the single full parse.
# The whole-response client (TASK-085 phase 2): the pure read chain
# the open lane already drives (client.head through bd/chunk), seeded
# with the leftover of the previous answer on the same connection. A
# re-seeded exchange never loses pipelined bytes.
# ---------------------------------------------------------------------
# The read start after one send: a failed send reports, a sent socket
# reads the whole answer with the chain. The seed rides acc, the same
# wiring client.sent gives the stream loop.
# One whole-response exchange: render, send, read. The seed is the
# leftover of the previous answer on the same connection.
# The fail answer of one loop exit: the socket plus the error. The
# entries close; the loop only reports.
# The counts answer: the stream form's (total, chunks) plus the unread
# bytes; the response half stays the dummy the buffered form owns.
# The stream client loop, phase by phase: 0/1/2 read the head (16KB a
# turn, 64 turns, the blank-line cut, and the 64 KiB budget of Phase
# 4.5: the accumulation is tail-safe, and past the budget the read
# routes to the empty-fuel arm, which answers the 413 of the floor --
# the client never answered 431 and keeps not answering it); 3 parses,
# frames through x_h1.frame_of and hands the head over; 4 drops an
# interim 1xx and re-seeds, or routes the head answer; 5 routes that
# answer; 6 asks the framing for the next chunk; 7 delivers it and
# acts; 9 reads more body and 10 takes the read back (a peer that
# closes mid-body is 400 "eof"); 13 routes the chunked terminator. act
# rides the last answer decoded to a code.
# The entries close the socket, not the loop: the on entries need the
# socket and the unread bytes back to send the next request, so the
# loop answers counts, response and leftover in one triple.
              # The accumulation and the budget of client.head, the
              # same wiring (TASK-081 Phase 4.5).
              # `found` carries the interim flag into phase 4 (the slot is
              # free after phase 2): a 1xx head is dropped without ever
              # reaching the handler (TASK-042 phase 4b).
      # The terminator's synthetic event carries no bytes, so it ends
      # the download without counting one more chunk.
# The stream read start: a failed send reports, a sent socket enters
# the events loop with the seed as its head accumulator. The socket
# arrives dialed -- the entries name no transport and no dial.
# One streamed exchange: render, send, read the events. The seed is the
# leftover of the previous answer on the same connection, so a re-seeded
# entry never loses pipelined bytes.
# Closes the socket and answers the collected response.
# Closes the socket and answers the collected responses.
# Closes the socket and answers the counts of one streamed exchange.
# Closes the socket and answers the collected response.
# The client dials (TASK-081 Phase 3, user decision): the module names
# its own transports on the client side. The plain dial speaks TCP by
# address; resolve the name first when the host is not an address. The
# secure dial verifies the chain and the insecure dial does not
# (_insecure is the house word for a loopback or self-signed cert);
# both offer no ALPN, so the H1 lane owns the protocol. Every entry
# has a _secure and an _insecure twin over these dials.
# The close-and-report leaf of the dialed vectors: a failed handshake
# closes the socket and answers Fail; a done one answers the socket,
# the response and the rest in one triple, so the caller owns the
# transport after the 101.
# The conn arm of the open family: a failed dial owns no socket, so its
# Fail goes out with no close; a done dial runs the exchange and the
# rewrap closes on a failed handshake.
# The open handshake over TCP: dial, run the exchange, answer the
# socket, the response and the rest.
# The open handshake over verified TLS.
# The open handshake over TLS without chain verify.
# The conn arm of one streamed request: a dialed socket, the body
# events to the handler, close. The templates stay open, so a caller
# that dials itself drives the same core. The lane always closes after
# the answer, so it announces "Connection: close" like the buffered
# twin (RFC 9112 9.3).
# One streamed request over TCP: dial, count the body events, close.
# The render gate answers 400 before any byte leaves, the code the
# deleted one-shot wrapper answered.
# One streamed request over verified TLS.
# One streamed request over TLS without chain verify.
# The conn arm of one buffered request: a dialed socket, one whole-
# response exchange on the pure chain, close. The request rides one
# HTTP.Request, the signature of the H2 client.once twin. The lane
# always closes after the answer, so it announces "Connection: close"
# (RFC 9112 9.3: a client that never reuses the connection says so).
# One buffered request over TCP: dial, fold the whole answer into one
# Response, close.
# One buffered request over verified TLS.
# One buffered request over TLS without chain verify.
# The keep-alive batch of streamed requests: each answer's leftover
# seeds the next read on the same socket, the counts add up, the close
# runs once at the end. The recursion rides the request list.
# The conn arm of the streamed batch: N requests in order on one dialed
# socket, the counts add up, close once.
# N streamed requests in order over TCP: the sequential reuse the
# server loop owns, counted.
# N streamed requests in order over verified TLS.
# N streamed requests in order over TLS without chain verify.
# The keep-alive batch of buffered requests: the responses collect in
# request order, each leftover seeds the next read, the close runs once
# at the end. The recursion rides the request list.
# The conn arm of the buffered batch: N requests in order on one dialed
# socket, the whole responses in request order, close once.
# N buffered requests in order over TCP.
# N buffered requests in order over verified TLS.
# N buffered requests in order over TLS without chain verify.
# The convenience layer (TASK-083): the H1 twins of the H2 families, over
# the named entries above. request[_bytes][_insecure] is the TLS pair: the
# bare name verifies the chain and _insecure does not, with the core
# validator refusing a bad request with 400 before the dial.
# fetch[_bytes][_insecure] reads the URL with the core reader. The scheme
# picks the transport: https walks the TLS dial by flag, http walks the
# TCP of client.once with the flag idle. The marker only turns the chain
# check off, never the transport (the house rule the wsm module records).
# ---------------------------------------------------------------------
# One buffered request over TLS by flag: the bare dial verifies, the
# insecure dial does not. The TCP dial stays on client.once.
# request: any method with a String body; answers the response body as
# String. request_bytes takes raw bytes in and answers raw bytes. Both
# gate the request through the core validator and refuse a bad request
# with 400 before the dial, like the H2 twin does.
# fetch: GET by URL over the core reader (HTTP.x_url.read). The scheme
# picks the arm: https walks the TLS dial by flag, http walks the TCP of
# client.once with the flag idle — the marker only turns the chain check
# off, never the transport.
# H1 streaming upload (Phase 6): the H1 leg of server.stream, speaking
# SrvEv/SrvOut like the H2 httpx_stream lane in ./http2.bend. The
# connection keeps the HTTP/1.1 policy: it stays for the next request
# unless the request carries "connection: close", the handler cancels,
# or an early answer leaves body bytes unread. Backpressure
# is the read itself — at most one recv per chunk, so a handler that stops
# saying Continue stops the reads. Slot is 1: H1 has no stream ids, and
# 1 is also the sid the H2 client opens with. Cancel closes without a
# response (the answer the tree's CT.Cancel gives); RespondEarly renders
# and closes. A malformed chunked body is 400, the code the one-shot H1
# server answers. Transport is three templates like every server lane.
# ---------------------------------------------------------------------
# The H1 stream contract (TASK-085): the accumulator rides the event,
# the Node shape. The handler is the app: it pushes each chunk onto its
# own reversed body and hands the body back, so the loop only
# transports the value and never accumulates. A handler that wants no
# body keeps answering H1Continue{Nil{}} and the memory stays flat.
# What the head answer means: 0 go read the body, 1 respond now,
# 2 close without responding. Asking for more on a message with no
# body is a close — there is no chunk coming.
# What one body chunk answer means. Continue past the last chunk is a
# close — there is nothing left to hand over. The handler's accumulator
# rides the answer, so the next event carries the body the app built.
# The stream answer now re-seeds like the buffered form: keep-alive is the
# HTTP/1.1 default, so the connection stays for the next request unless the
# peer asked to close. The loop arms gate the re-seed on the request's
# "connection: close" and on an unread body (an early answer that leaves
# body bytes behind cannot reuse the connection, so it closes).
# Renderability gate for a handler response (TASK-030). x_h1.show_resp and
# x_h1.show_resp_head render the handler's headers through the same
# x_h1.render_hs.go the client uses, verbatim, so a CR/LF/NUL in a name or
# value would end the field early and ship the rest as response headers
# nobody asked for — response splitting, and the classic way to get one is
# a decoded query/path echoed into Location or Set-Cookie.
#
# The whole response is replaced by a bare 500 rather than dropping the
# offending field: rendering it at all IS the injection, and silently
# shipping a narrower response than the handler asked for hides the bug
# that produced it. A 101 with bad headers falls into the same 500, so the
# upgrade is refused instead of half-negotiated.
#
# TASK-081 moved the gate above the stream answer: every handler answer
# rides it now. The stream RespondEarly path used to render verbatim, so
# a pure handler shipped the split the buffered lane refused.
# The rendered half of the stream answer, matched on the checked response:
# a computed match is illegal, so the gate's answer rides a parameter.
# A terminal code the peer must see before the connection ends: the same
# rule the keep-alive machine uses (400..599 is a status this server
# renders; 0 "close" and the 6xx transport codes are not).
# The terminal code of a failed head read: 400/413/431/502 ride out as a
# response, 0 "close" and the transport codes do not.
# The head answer slot for a validated head: the handler's head event when
# the head is clean, the refusal code when it is not (the handler never
# sees a refused request). The code rides in the slot's first half and the
# loop routes on it with server.stream.err_phase, so a match never has to
# scrutinize a computed value.
# got B (TASK-040): one x_h1.split traversal for head-lines and rest,
# where the pair rides in as a parameter (E1 rejects a computed variant).
# The request head, parsed. The bytes that arrived with the head seed
# the pending buffer — a request that arrives whole in one packet must
# not lose its body.
# The answer ladder the buffered form owns: needs_body and sock_of are
# shared leaves, then the read_next/stop pair every answer returns
# through, the told family (a terminal code the peer must see), and the
# respond/answer pair the fold and the open lane both call. The keep-alive
# decision lives in loop.server's phase 8, fed by this ladder.
# ---------------------------------------------------------------------
# The answer path never closes the socket: it hands it back to the server
# loop in the very pair type the read phases use, so the loop's re-entry
# phase is the single place that decides reuse vs close.
#   read_next(s, rest) -> Done{rest}: the answer is out, read the next
#     request, seeded with the bytes already read past this one.
#   stop(s, e)         -> Fail{e}: this connection ends here. e is the
#     send/read error, or (413/502, ...) for a terminal answer, or
#     (0, "close") for a peer that asked for close.
# Fail already means "stop" in the read phases, so no second outcome type
# is invented. The loop cannot be a mutual recursion (respond -> loop ->
# fold -> ... -> respond): Bend only sees defs already defined, so
# loop.server is the one def allowed to loop and the answer path ends by
# returning to it.
# A terminal code the peer must see before the connection ends: 400..599 is
# a status this server renders (the parse errors, the 413 caps, the 431
# head cap), 0 ("close") and the 6xx transport codes (TLS/DNS) are not, and
# a send that already failed is not retried.
# A 101 outside the open lane has no tunnel to hand over. Send the
# head (with the handler's Upgrade/Connection fields) and close. The
# old path rendered it with show_resp, which dropped those fields,
# injected Content-Length: 0 and kept the connection in H1.
# The (0, "close") answer stops the loop, and the loop's close path
# closes the socket. A send that already failed returns its own error.
# Go drains a body under 256 KiB, then sends a 500 ms wait after
# CloseWrite for the rest (net/http rstAvoidanceDelay). Node resumes
# the request stream and drains it all; hyper tries one poll and closes.
# The Base Socket has no CloseWrite, so the shape here is send, wait,
# close. Measured on this box under 8x CPU load: 1 ms 99/100,
# 10 ms 98/100, 50 ms 100/100 for h1spec 2.1/6. Keep 50 ms.
# The four loops (TASK-081 Phase 1, TASK-085 collects): the server lane
# rides loop.server for stream events and loop.collect for one whole
# request per ~B call, both with keep-alive. The machines
# the loop replaced are gone (bd, cl, chunk, go, checked, ruled, parsed,
# head, serve_start, h1_spawn, h1_conn, stream.go, stream.start,
# stream.spawn, stream.conn, and the open-lane twin of the same names);
# what remains serves the open lane and the client lanes. The open lane
# rides loop.open, loop.collect's twin with the 101 gate (phase 14):
# one whole request per ~H call, then 101 lends the socket to ~K and
# anything else rejoins the keep-alive.
# Phase 3 added the client loop: loop.client reads the answer events
# and counts them, while client.exch reads one whole answer on the pure
# chain (client.head through bd/chunk). The one-shot wrapper the fold
# replaced (x_h1.exch, x_h1.exch.done) and the stream machine it absorbed
# (x_h1.cli.stream.go and its entries) are gone; the plain read chain
# (client.head through bd/chunk) stays, because the open lane
# (Phase 4) and the direct tests drive it.
# Phase 4 closed the open lane: client.open is the 101 machine of the
# client namespace, the ladder client.open.sent/send/fit feeds it, and
# the wsm calls client.open.exch (the old alias is gone, TASK-082). Both
# client head reads (this loop and client.head) now carry the 16384
# byte cap: past it the empty-fuel arm answers 413, because the raw
# List.append faults near 32k cells and the 64-turn floor could never
# fire first.
# ---------------------------------------------------------------------
# The collect routing leaves: 0 read the body, 1 answer now (the
# method carries no body), 2 refuse with 413 (a Content-Length past the
# 2 MiB cap). A chunked body answers 0 whatever the length field says.
# The collect chunk routing: 0 keep reading (the length field is
# not the end of a chunked body, the terminator is), 1 the length-
# delimited body is whole, 2 the decoded body passed the 2 MiB cap.
# The collect answer: the request from the threaded head pieces
# plus the folded body, through the answer ladder (the 500 guard,
# the keep-alive seed, the close).
# The whole-request keep-alive machine (TASK-085 phase 2, collect): one
# request per ~B call, off the stream hot path. It shares the pure
# substrate with the stream loop (split, head_err, frame.next,
# chunk_step, safe_resp) and answers through the shared answer ladder.
# What it owns is the reversed accumulator, the 2 MiB body cap and one
# ~B call per request. The rejoin of the 101 lane re-seeds this machine,
# so a connection that answers an upgrade refusal keeps serving.
# The stream server loop (TASK-085 phase 2): the hot path holds one
# chunk per event and never buffers a body. Phase by phase: 0/1/2 read
# the head (16 KB a turn, 64 turns, answer 431 past either cap); 3
# parses, validates and frames the head (400 before any body byte) and
# threads the request pieces; 4 refuses a bad head; 5 routes the head
# answer; 6 takes the framing answer back; 7 routes the data answer; 8
# re-seeds the keep-alive; 9/10 read more body; 12 routes the read the
# framing asked for; 13 routes the chunked terminator. The loop keeps
# the connection like the buffered machine: it closes on "connection:
# close", on Cancel, and on an early answer with body bytes unread.
#
# The head accumulator keeps `List.append` under the 16384 cap of
# x_h1.head_max, the margin the probes measured (the raw append dies
# between 24577 and 32768 cells). Raise the cap and the append grows past
# that stack limit; swap the accumulator for x_rev_push first, the way
# the body reader already did.
# Per-connection entries over the two machines: ~go is the per-socket
# start (loop.server for the stream lane, loop.collect for the
# whole-request lane), so one spawn/conn pair serves both.
# The stream form: the pure handler answers each event and owns the
# body accumulator.
# The buffered form: the loop collects the whole request and the IO
# handler answers it once.
# The named accepts: the server side of the client dials. server.accept
# is the plain TCP accept; server.accept_secure is the TLS one with the
# certificate and key it serves. The server has no _insecure: it serves
# a certificate and verifies no chain, so there is no verify step to
# skip -- the _insecure word names the client's act.
# The accept entries over the two forms, one twin per transport. A
# caller that owns its transport accepts itself and drives the .conn
# arms above. `once` counts connections, not requests.
# The accept loop never shrinks the listener, so the checker cannot prove
# it ends. @unsafe marks only that loop, like every accept loop the
# facade owns today.
# H1 upgrade lane (101): the whole-request 101 gate over loop.open, the
# collect twin with a single buffered handler. Unlike server.answer
# (which hands the socket BACK to the loop's re-entry phase as
# read_next/stop), the 101 arm never returns the socket to the loop: on
# 101 it sends the head and calls ~K(sock, rest), and the socket stays
# with ~K until the WS loop closes it. Anything else answers through
# the normal respond and re-enters phase 8 with the leftover seed, so a
# ~H that refuses the upgrade reuses or closes exactly like the collect
# form. The bytes on the wire are unchanged.
# A 101 body is dropped (a 101 carries none); only status and headers
# ride show_resp_head.
# ---------------------------------------------------------------------
# The open whole-request keep-alive machine: loop.collect's twin for
# the 101 lane. Same head caps (431 past either), same body grammar
# and 2 MiB cap, same keep-alive re-entry — but the three answer sites
# stash the checked response and the keep flag, then step to phase 14,
# which gates on 101: a 101 lends the socket to ~K and ends the lane,
# anything else rejoins phase 8. A refusal stays in the lane, so the
# next pipelined request can still upgrade.
# ---------------------------------------------------------------------
# The open family's runners: the per-socket start, the fork wrapper
# and the conn arm. The named accepts mirror server.* with the upgrade
# handler contract. `once` counts connections, not requests.

## TASK-090 phase 4 — the reversed cut and the fragment accumulator

The text above describes the body path as it was before phase 4. Two
notes are now out of date and this section replaces them.

The CL cut (`frame.cl_cut`) no longer flattens. `x_h1.take_rest`
already walks the buffer once and answers the cut reversed, so the cut
is that reversed list: `Got.unit` leaves the cut in reverse order. The
chunked codec follows the same rule: `x_h1.take_rev` stores each slice
reversed in `ChunkSt.acc`, and `x_h1.chunk_close` joins them into the
reversed body (`chunk_close.rev` flips the fragment list with a tail
pass, `chunk_close.go` appends each reversed slice, also tail). So
`Got.unit` is reversed for both framings, and it is the only contract
change: `HTTP.UnitOut` itself keeps its shape.

The buffered loops (`loop.collect`, `loop.open`, `server.collect.answer`)
and the client body readers (`client.bd`, `client.chunk`) keep their
body accumulator as a list of reversed fragments, `List<List<U32>>`.
The push is `chunk <> rev`, a cons: no copy. The one flatten is
`x_h1.x_cat_frags` at the answer, one tail pass per byte. The copy
count per byte of body is therefore:

| path | before | after |
|---|---|---|
| server/client CL | 4 | 2 |
| client/server chunked | 5 | 3 |

(before: take_rest or x_take32 twice, the cut's x_cat, the x_rev_push,
the answer's x_cat; after: the cut and the flatten.) The floor with a
flat `Request.body`/`Response.body` is 1 copy, which needs the
(carried_len) representation of the last fragment: the cut would hand
back the buffer slice without copying and the flatten would stop at the
declared length.

`client.bd` seeds its accumulator with `x_h1.take_rev(got0, rest)` and
carries the bytes past the body in its `tail` parameter, so the answer
does not trim with `x_take32` any more and the leftover reaches the
keep-alive seed unchanged. Its completion test stays `need`.

The two STREAM lanes (`loop.server`, `loop.client`) keep the forward
contract of their public event: `H1ReqData.chunk` and
`HTTP.StreamData.chunk` still arrive in order, because the handler
builds its own accumulator. Each stream lane pays the one `x_cat` that
restores the order of the cut, which is the copy the buffered lanes
saved; their `rev` stays a flat reversed list.

Bend rules this shape needs, for the next reader:

- `xs <> ys` is a cons ONLY when `xs` is the element type of `ys`;
  two flat lists do not concat with `<>` (use `List.append`). That is
  what makes the fragment push free.
- A joint match lists its params in declaration order (`match a b`),
  and a nested match over two params needs `@unsafe`.
- `x_h1.chunk_close` must stay tail-recursive: a peer can send 2 MiB
  of 1-byte chunks, so the fragment count is unbounded by the body cap.

## TASK-090 phase 4, second round — the forward cut and the 128 MiB cap

The text above describes the body path before this round. Three things
changed and this section replaces the older paragraphs.

**The cut is forward, not reversed.** `x_h1.take_rest` keeps the source
list. When the walk runs out (the buffer holds fewer bytes than the body
still needs) it answers that buffer itself, untouched and in order. Only
a buffer that straddles the body end is cut, and its reversed prefix is
turned back with one `x_cat` inside `frame.cl_fin.go`. `x_h1.unrev`
picks the arm from `rest` being empty. So `frame.next` now hands a
FORWARD chunk for content-length, and the copy count for a buffer wholly
inside the body is zero.

**The fragment accumulators follow that order.** The buffered lanes
(`loop.collect`, `loop.open`, `client.bd`) store forward fragments and
join them with `x_h1.chunk_close.go`, one tail pass. The chunked codec
still answers a reversed unit (`chunk_step` -> `chunk_close`), so
`x_h1.body_cat(chunked, frags)` picks the join: `x_cat_frags` for the
reversed chunked fragments, `chunk_close.go` for the forward
content-length ones. `frame.fwd(chunked, chunk)` does the same for the
two STREAM lanes, which keep the forward contract of the public events.
`client.bd` takes its cut through `frame.cl_cut` in a new phase 2, so
its body path is one copy (the join) like the server's.

`x_h1.take_rev` stays: the chunked decoder stores reversed slices and
the chunked join needs them that way.

**Caps.** `x_h1.body_max()` is 134217728 (128 MiB) and
`x_h1.body_fuel()` is 8200n, so the buffered lanes accept a 128 MiB
body; the client lanes seed their read counter from `body_fuel()` too
(the head keeps its own 64 KiB gate). The STREAM lanes stay uncapped:
they hold one chunk, and `fuel` only counts head reads there.
A body's memory is the whole point: the runtime costs about 150 bytes of
RSS per body byte (measured: 128 MiB in one `List<U32>` = 19,9 GiB), and
a buffered body is the fragments plus the flat answer, so:

| body | RSS measured |
|---|---|
| 16 MiB | 4,2 GiB |
| 32 MiB | 8,7 GiB |
| 64 MiB | 14,4 GiB |

128 MiB needs about 29 GiB of free RAM. The cap allows it; the machine
decides. That is why the over-cap tests now declare the length in the
head: proving the mid-body 413 needs 128 MiB on the wire.

**Where the time goes now.** A raw TCP pump (no HTTP) moves 64 MiB in
15,5 s on this box: the native `recv_bytes` builds one cons cell per
byte and `send_bytes` packs one, so the transport, not the H1 code, is
the floor. The H1 stream lane adds about 20% over that floor (it reads
the chunk once to count it); the buffered lanes add the one join pass.

## RSS: the interpreter is the peak, not the lane

Measured on the same box, 1 GiB of body, 16 KiB chunks. The STREAM lane
holds one chunk, so its live set is 16 KiB. Two ways to run the same
program:

| 1 GiB stream | time | peak RSS |
|---|---|---|
| `bend file.bend` (compile + interpreted run), download | 314,6 s | 4,34 GB |
| `bend file.bend` (compile + interpreted run), upload | 322,1 s | 4,00 GB |
| `bend file.bend -o bin`, download | 52,2 s | **6,7 MB** |
| `bend file.bend -o bin`, upload | 48,3 s | **6,7 MB** |
| Node, same shape, download | 1,24 s | 93,6 MB |
| Node, same shape, upload | 0,79 s | 80,8 MB |

The 6,7 MB does not move between 64 MiB and 1 GiB: that is the proof
that the lane stores nothing. The interpreted 4,34 GB decomposes into
1,33 GB of compilation (`bend lib/http1.bend --check-only` measures it
alone; `bend` compiles before it runs and never gives that memory back)
plus the interpreter's heap: it builds the received bytes as interpreter
cons cells and grows the heap in steps instead of returning it. The
curve: 3 MB, 1,36 GB at 5 s (the compiler), 2,54 GB at 10 s, then a slow
creep to 4,3 GB. The same program at 1 MiB peaks at 1,59 GB, at 64 MiB
at 2,62 GB: the growth is sublinear in the body, so it is a heap
high-water, not storage. A raw TCP pump with no HTTP (`recv_bytes` +
`send_bytes` in a loop, interpreted) peaks at 0,68 GB for the same 1 GiB,
and at 308 MB compiled.

The buffered lane DOES store the body, and its RSS is linear in it:

| buffered download | time | peak RSS |
|---|---|---|
| interpreted 64 MiB | 22,6 s | 10,6 GB |
| interpreted 128 MiB | (killed at 85%) | 24,1 GB |
| **compiled 64 MiB** | 2,88 s | 1,58 GB |
| **compiled 128 MiB** | 5,87 s | **3,15 GB** |
| Node, 1 GiB collected and joined | 2,07 s | 2,18 GB |

The compiled 24,6 B per body byte is the representation: the fragments
(the receive's cons cells) plus the one flat join, so twice a cons cell.
Node pays 2,18 GB for 1 GiB because a Buffer is one contiguous
allocation. Under the interpreter the same 128 MiB needs about 28 GB,
which is why the cap looked unreachable: it is the interpreter's
representation, not the lane.

So: the wire cost of the stream lane is one recv cons per byte plus one
send pack per byte (both native, `lib/effs/`), which a compiled binary
does at 20,6 MB/s with a 6,7 MB working set. The framing code adds
nothing to that.

**The chunked decoder emits each payload piece as it arrives.** State 2
used to slice the payload into a reversed fragment and keep it until the
chunk ended; `x_h1.chunk_piece` now answers the piece at once. A buffer
that is entirely payload rides through with no copy; the one buffer that
holds the chunk end is cut with `x_take32` (two passes, bounded by a
recv). State 8 (the peek that used to answer the whole accumulated
chunk) is gone: after the payload CRLF the next byte is the next size
line or the trailer end, which state 0 already routes, and the lanes
answer on `HTTP.End`. So a 256 MB chunk no longer accumulates before the
first event, and `x_h1.take_rev`, `x_h1.chunk_close` (all three defs),
`x_h1.x_cat_frags` and `frame.fwd` are deleted: both framings now hand
forward fragments and the only join is `x_h1.frag_join`.

The trade-off, measured in process: for a chunk that fits whole in one
buffer (the shape `ck_cost` builds) every chunk is a prefix cut, so the
path costs two passes per byte where the reversed-fragment version cost
one plus the un-reverse. For chunks larger than a recv (what a real
chunked stream looks like) every interior buffer is a pass-through, so
the cost is the join-only path. The code pays the boundary case to stop
holding whole chunks.
```
