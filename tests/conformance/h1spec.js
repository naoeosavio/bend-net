// h1spec: the H1 conformance prober (task-086). Raw TCP against the
// fixture (examples/http1/stress_h1.bend), no http module: the prober
// must send bytes a real client never emits. Case ids mirror the RFC
// section they pin (h1/9112-<section>-<slug>), like h2spec numbers its
// suites. Output is one PASS/FAIL line per case plus DONE p/t.
// Exit 0 with a written report; exit 2 when the server is unreachable.
import net from "node:net";

const HOST = process.argv[2] ?? "127.0.0.1";
const PORT = Number(process.argv[3] ?? 18961);
const ONLY = process.argv[4] ?? null;
const TIMEOUT_MS = 3000;

let pass = 0;
let total = 0;

function ok(id) {
  total += 1;
  pass += 1;
  console.log(`PASS ${id}`);
}

function fail(id, why) {
  total += 1;
  console.log(`FAIL ${id} ${why}`);
}

/**
 * Opens one raw connection or throws (harness error, not a case fail).
 * @returns {Promise<net.Socket>} - The connected socket.
 */
function connect() {
  return new Promise((resolve, reject) => {
    const sock = net.connect(PORT, HOST, () => resolve(sock));
    sock.once("error", reject);
  });
}

/**
 * Reads until the blank line ends the head, or the timeout fires.
 * @param {net.Socket} sock - The open socket.
 * @returns {Promise<Buffer>} - The head bytes (with any overread kept).
 */
function readHead(sock) {
  return new Promise((resolve, reject) => {
    let acc = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error("head timeout"));
    }, TIMEOUT_MS);
    const onData = (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      if (acc.includes("\r\n\r\n")) {
        clearTimeout(timer);
        sock.off("data", onData);
        resolve(acc);
      }
    };
    sock.on("data", onData);
    sock.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}

/**
 * Reads until EOF (the server closed) or the timeout fires.
 * @param {net.Socket} sock - The open socket.
 * @param {Buffer} seed - Bytes already read.
 * @returns {Promise<Buffer>} - All bytes.
 */
function readAll(sock, seed) {
  return new Promise((resolve) => {
    let acc = seed ?? Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      resolve(acc);
    }, TIMEOUT_MS);
    sock.on("data", (chunk) => {
      acc = Buffer.concat([acc, chunk]);
    });
    const done = () => {
      clearTimeout(timer);
      resolve(acc);
    };
    sock.once("end", done);
    sock.once("close", done);
    sock.once("error", done);
  });
}

/**
 * Parses the status code of a head buffer.
 * @param {Buffer} buf - Bytes starting with the status line.
 * @returns {number} - The status code, or -1 when unparsable.
 */
function statusOf(buf) {
  const m = buf.toString("latin1").match(/^HTTP\/1\.[01] (\d{3})/);
  return m ? Number(m[1]) : -1;
}

/**
 * Checks a header line presence (case-insensitive name and value).
 * @param {Buffer} buf - The head bytes.
 * @param {string} name - The header name.
 * @param {string} want - The wanted value substring.
 * @returns {boolean} - True when present.
 */
function hasHeader(buf, name, want) {
  const lines = buf.toString("latin1").split("\r\n");
  const lower = `${name.toLowerCase()}:`;
  return lines.some(
    (l) =>
      l.toLowerCase().startsWith(lower) &&
      l.slice(lower.length).toLowerCase().includes(want.toLowerCase())
  );
}

/**
 * Reads one head-framed response: head, then exactly Content-Length
 * body bytes (every fixture answer carries Content-Length).
 * @param {net.Socket} sock - The open socket.
 * @param {Buffer} over - Overread bytes from a previous read.
 * @returns {Promise<{head: Buffer, body: Buffer, over: Buffer}>} - Parts.
 */
async function readResponse(sock, over) {
  const first = over && over.length > 0 ? over : await readHead(sock);
  const idx = first.indexOf("\r\n\r\n");
  const head = first.subarray(0, idx + 4);
  let rest = first.subarray(idx + 4);
  const m = head.toString("latin1").match(/content-length:\s*(\d+)/i);
  const len = m ? Number(m[1]) : 0;
  while (rest.length < len) {
    const chunk = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("body timeout")), TIMEOUT_MS);
      sock.once("data", (c) => {
        clearTimeout(timer);
        resolve(c);
      });
      sock.once("error", (e) => {
        clearTimeout(timer);
        reject(e);
      });
      sock.once("close", () => {
        clearTimeout(timer);
        resolve(Buffer.alloc(0));
      });
    });
    if (chunk.length === 0) break;
    rest = Buffer.concat([rest, chunk]);
  }
  return { head, body: rest.subarray(0, len), over: rest.subarray(len) };
}

/** Sends bytes and flushes. */
function send(sock, str) {
  return new Promise((resolve, reject) => {
    sock.write(str, (e) => (e ? reject(e) : resolve()));
  });
}

/** Closes quietly. */
function close(sock) {
  sock.destroy();
}

// --- cases: head rules (phase 1) ---

async function caseSanityGet() {
  const id = "h1/9112-2.2-sanity-get";
  const sock = await connect();
  try {
    await send(sock, "GET /echo HTTP/1.1\r\nHost: x\r\n\r\n");
    const { head, body } = await readResponse(sock, null);
    if (statusOf(head) !== 200) return fail(id, `status ${statusOf(head)}`);
    if (!hasHeader(head, "content-length", "0")) return fail(id, "no length 0");
    if (body.length !== 0) return fail(id, `body ${body.length}`);
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseKeepAliveReuse() {
  const id = "h1/9112-6.3-keep-alive-reuse";
  const sock = await connect();
  try {
    let over = null;
    for (let i = 0; i < 2; i++) {
      await send(sock, "GET /echo HTTP/1.1\r\nHost: x\r\n\r\n");
      const r = await readResponse(sock, over);
      over = r.over;
      if (statusOf(r.head) !== 200) return fail(id, `req ${i} status ${statusOf(r.head)}`);
    }
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseConnClose() {
  const id = "h1/9112-6.3-conn-close";
  const sock = await connect();
  try {
    await send(sock, "GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    const raw = await readAll(sock, await readHead(sock).catch(() => Buffer.alloc(0)));
    if (statusOf(raw) !== 200) return fail(id, `status ${statusOf(raw)}`);
    if (!raw.includes("\r\n\r\n")) return fail(id, "no head");
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseClEcho() {
  const id = "h1/9112-6.3-cl-echo";
  const sock = await connect();
  try {
    await send(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
    const { head, body } = await readResponse(sock, null);
    if (statusOf(head) !== 200) return fail(id, `status ${statusOf(head)}`);
    if (body.toString() !== "hi") return fail(id, `body ${body}`);
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseChunkedBasic() {
  const id = "h1/9112-7.1-chunked-basic";
  const sock = await connect();
  try {
    await send(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n");
    const { head, body } = await readResponse(sock, null);
    if (statusOf(head) !== 200) return fail(id, `status ${statusOf(head)}`);
    if (body.toString() !== "Wikipedia") return fail(id, `body ${body}`);
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseChunkedTrail() {
  const id = "h1/9112-7.1-chunked-trail";
  const sock = await connect();
  try {
    await send(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nWiki\r\n0\r\n\r\nX");
    const raw = await readAll(sock, null);
    if (statusOf(raw) !== 400) return fail(id, `status ${statusOf(raw)}`);
    if (raw.includes(" 200 ")) return fail(id, "200 before 400");
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseClEof() {
  const id = "h1/9112-6.3-cl-eof";
  const sock = await connect();
  try {
    await send(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nConnection: close\r\n\r\nab");
    sock.end();
    const raw = await readAll(sock, null);
    if (statusOf(raw) !== 400) return fail(id, `status ${statusOf(raw)}`);
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function casePipeline() {
  const id = "h1/9112-6.3-pipeline";
  const sock = await connect();
  try {
    await send(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhiPOST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
    const r1 = await readResponse(sock, null);
    const r2 = await readResponse(sock, r1.over);
    if (statusOf(r1.head) !== 200) return fail(id, `req 0 status ${statusOf(r1.head)}`);
    if (statusOf(r2.head) !== 200) return fail(id, `req 1 status ${statusOf(r2.head)}`);
    if (r1.body.toString() !== "hi" || r2.body.toString() !== "hi") return fail(id, "body order");
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseUpgrade() {
  const id = "h1/9112-2.2-upgrade-101";
  const sock = await connect();
  try {
    await send(sock, "GET /up HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\nrest-bytes");
    const raw = await readAll(sock, null);
    if (statusOf(raw) !== 101) return fail(id, `status ${statusOf(raw)}`);
    if (!hasHeader(raw, "upgrade", "websocket")) return fail(id, "no upgrade head");
    if (!raw.toString().endsWith("rest-bytes")) return fail(id, "no rest echo");
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseRefuseRejoin() {
  const id = "h1/9112-2.2-refuse-rejoin";
  const sock = await connect();
  try {
    await send(sock, "GET /refuse HTTP/1.1\r\nHost: x\r\n\r\n");
    const r1 = await readResponse(sock, null);
    if (statusOf(r1.head) !== 200) return fail(id, `refuse status ${statusOf(r1.head)}`);
    await send(sock, "GET /up HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nrest2");
    const raw = await readAll(sock, r1.over);
    if (statusOf(raw) !== 101) return fail(id, `up status ${statusOf(raw)}`);
    if (!raw.toString().endsWith("rest2")) return fail(id, "no rest echo");
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function caseSplit500() {
  const id = "h1/9112-3.2-split-101";
  const sock = await connect();
  try {
    await send(sock, "GET /split HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    const raw = await readAll(sock, null);
    if (statusOf(raw) !== 500) return fail(id, `status ${statusOf(raw)}`);
    if (raw.toString("latin1").toLowerCase().includes("x-split")) return fail(id, "split leaked");
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

// A 400 below means: one status line 400, a framed (Content-Length)
// body or an empty one, then EOF. The lane closes refusals.
async function expectRefusal(id, req, want) {
  const sock = await connect();
  try {
    await send(sock, req);
    const raw = await readAll(sock, null);
    if (statusOf(raw) !== want) return fail(id, `status ${statusOf(raw)}`);
    ok(id);
  } catch (e) {
    fail(id, e.message);
  } finally {
    close(sock);
  }
}

async function run() {
  // [id, case]: the id mirrors the RFC section the case pins.
  const cases = [
    ["h1/9112-2.2-sanity-get", caseSanityGet],
    ["h1/9112-6.3-keep-alive-reuse", caseKeepAliveReuse],
    ["h1/9112-6.3-conn-close", caseConnClose],
    ["h1/9112-3.2-host-missing", () => expectRefusal(
      "h1/9112-3.2-host-missing",
      "GET /echo HTTP/1.1\r\n\r\n",
      400
    )],
    ["h1/9112-3.2-host-dup", () => expectRefusal(
      "h1/9112-3.2-host-dup",
      "GET /echo HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
      400
    )],
    ["h1/9112-3.2-host-empty", () => expectRefusal(
      "h1/9112-3.2-host-empty",
      "GET /echo HTTP/1.1\r\nHost:\r\n\r\n",
      400
    )],
    ["h1/9110-7.2-version-10", () => expectRefusal(
      "h1/9110-7.2-version-10",
      "GET /echo HTTP/1.0\r\n\r\n",
      200
    )],
    ["h1/9112-6.1-te-cl", () => expectRefusal(
      "h1/9112-6.1-te-cl",
      "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
      400
    )],
    ["h1/9112-6.1-te-gzip", () => expectRefusal(
      "h1/9112-6.1-te-gzip",
      "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
      400
    )],
    ["h1/9112-6.3-cl-dup", () => expectRefusal(
      "h1/9112-6.3-cl-dup",
      "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
      400
    )],
    ["h1/9112-6.3-cl-bad", () => expectRefusal(
      "h1/9112-6.3-cl-bad",
      "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
      400
    )],
  ];
  const big = "A".repeat(17000);
  cases.push(["h1/9112-5.5-head-cap", () => expectRefusal(
    "h1/9112-5.5-head-cap",
    `GET /echo HTTP/1.1\r\nHost: a\r\nx-pad: ${big}\r\n\r\n`,
    431
  )]);
  cases.push(["h1/9112-6.3-cl-echo", caseClEcho]);
  cases.push(["h1/9112-7.1-chunked-basic", caseChunkedBasic]);
  cases.push(["h1/9112-7.1-chunked-trail", caseChunkedTrail]);
  cases.push(["h1/9112-6.3-cl-eof", caseClEof]);
  cases.push(["h1/9112-6.3-pipeline", casePipeline]);
  cases.push(["h1/9112-2.2-upgrade-101", caseUpgrade]);
  cases.push(["h1/9112-2.2-refuse-rejoin", caseRefuseRejoin]);
  cases.push(["h1/9112-3.2-split-101", caseSplit500]);
  const bigBody = "B".repeat(17000);
  cases.push(["h1/9112-5.3-body-cap", () => expectRefusal(
    "h1/9112-5.3-body-cap",
    `POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 17000\r\nConnection: close\r\n\r\n${bigBody}`,
    413
  )]);
  for (const [id, c] of cases) {
    // Single-case mode (the gate liveness probe): id as 4th argv.
    if (ONLY !== null && id !== ONLY) continue;
    await c();
  }
  console.log(`DONE ${pass}/${total}`);
}

try {
  await run();
} catch (e) {
  console.log(`ERROR ${e.message}`);
  process.exitCode = 2;
}
