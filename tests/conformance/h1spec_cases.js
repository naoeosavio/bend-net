// h1spec_cases: the case table of the H1 prober (task-086). One group
// per RFC area and one case per rule. The case ids follow h2spec:
// <suite>/<section>/<number>. Every case opens a fresh socket, sends
// bytes that a normal client never sends, and returns the observed
// text on a failure or null on a pass.
import * as Wire from "./h1spec_wire.js";

const PATH_ECHO = "/echo";
const PATH_UP = "/up";
const PATH_REFUSE = "/refuse";
const PATH_SPLIT = "/split";
const FIELD_HOST = "Host: x";
const FIELD_CLOSE = "Connection: close";
const FIELD_UPGRADE = "Connection: Upgrade";
const FIELD_WEBSOCKET = "Upgrade: websocket";
const FIELD_CHUNKED = "Transfer-Encoding: chunked";
const FIELD_LENGTH = "Content-Length";
// The H1 lanes cap a head at 16384 bytes. This count is past it, so a
// head must answer 431.
const HEAD_OVER_CAP_BYTES = 17000;
// The module's buffered body cap (x_h1.body_max). The declared length is
// past it; the probe sends one buffer only, because the head check answers
// 413 before any body byte.
const BODY_OVER_CAP_BYTES = 134217729;
// A status line is version, code, and reason phrase, then CRLF.
const STATUS_LINE = /^HTTP\/1\.1 200 [^\r\n]*\r\n/;

/**
 * Builds one request head.
 *
 * @param {string} method - The request method.
 * @param {string} path - The request target.
 * @param {string[]} fields - The field lines. The final blank is added.
 * @returns {string} - The head bytes.
 */
function head(method, path, fields) {
  return `${method} ${path} HTTP/1.1\r\n${fields.join("\r\n")}\r\n\r\n`;
}

/**
 * Runs one case body on a fresh socket and closes the socket after.
 *
 * @param {Object} ctx - The run context (host, port, timeout_ms).
 * @param {Function} body - Async function (sock) that returns the
 *   observed text, or null on a pass.
 * @returns {Promise<string|null>} - The observed text on a failure.
 */
async function with_socket(ctx, body) {
  const sock = await Wire.connect(ctx.host, ctx.port, ctx.timeout_ms);
  try {
    return await body(sock);
  } finally {
    Wire.close(sock);
  }
}

/**
 * Sends one request, checks the status of the answer, then checks that
 * the connection closed. The status is checked first, so a wrong
 * answer fails at once.
 *
 * @param {Object} ctx - The run context.
 * @param {string} request - The request bytes.
 * @param {number} want - The wanted status code.
 * @returns {Promise<string|null>} - The observed text on a failure.
 */
function expect_refusal(ctx, request, want) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, request);
    const head = await Wire.read_head(sock, ctx.timeout_ms);
    const status = Wire.status_of(head);
    if (status !== want) {
      return `status ${status}`;
    }
    const answer = await Wire.read_to_eof(sock, null, ctx.timeout_ms);
    if (!answer.closed) {
      return "connection stayed open";
    }
    return null;
  });
}

/**
 * Sends one request and reads the head of the answer. A case uses this
 * leaf when the server may keep the connection open after the answer.
 *
 * @param {Object} ctx - The run context.
 * @param {string} request - The request bytes.
 * @returns {Promise<Buffer>} - The bytes read, ending at the blank line.
 */
function ask_head(ctx, request) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, request);
    return Wire.read_head(sock, ctx.timeout_ms);
  });
}

/**
 * Checks one status code.
 *
 * @param {{bytes: Buffer}} answer - The answer to check.
 * @param {number} want - The wanted status code.
 * @returns {string|null} - The observed text on a failure.
 */
function expect_status(answer, want) {
  const status = Wire.status_of(answer.bytes);
  if (status !== want) {
    return `status ${status}`;
  }
  return null;
}

async function case_request_line(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("GET", PATH_ECHO, [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    const status = Wire.status_of(answer.head);
    if (status !== 200) {
      return `status ${status}`;
    }
    if (!Wire.has_header(answer.head, "content-length", "0")) {
      return "no Content-Length: 0";
    }
    if (answer.body.length !== 0) {
      return `body ${answer.body.length} bytes`;
    }
    return null;
  });
}

async function case_status_line(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("GET", PATH_ECHO, [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    const text = answer.head.toString("latin1");
    if (!STATUS_LINE.test(text)) {
      return `status-line ${text.split("\r\n")[0]}`;
    }
    return null;
  });
}

async function case_http_10(ctx) {
  const bytes = await ask_head(ctx, `GET ${PATH_ECHO} HTTP/1.0\r\n\r\n`);
  const status = Wire.status_of(bytes);
  if (status !== 200) {
    return `status ${status}`;
  }
  return null;
}

async function case_http_10_close(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, `GET ${PATH_ECHO} HTTP/1.0\r\n\r\n`);
    await Wire.read_head(sock, ctx.timeout_ms);
    const answer = await Wire.read_to_eof(sock, null, ctx.timeout_ms);
    if (!answer.closed) {
      return "connection stayed open";
    }
    return null;
  });
}

async function case_host_missing(ctx) {
  return expect_refusal(ctx, head("GET", PATH_ECHO, []), 400);
}

async function case_host_repeated(ctx) {
  const request = head("GET", PATH_ECHO, [FIELD_HOST, "Host: y"]);
  return expect_refusal(ctx, request, 400);
}

async function case_host_empty(ctx) {
  return expect_refusal(ctx, head("GET", PATH_ECHO, ["Host:"]), 400);
}

async function case_field_space_before_colon(ctx) {
  const fields = [FIELD_HOST, "x-pad : 1"];
  return expect_refusal(ctx, head("GET", PATH_ECHO, fields), 400);
}

async function case_head_cap(ctx) {
  const pad = `x-pad: ${"A".repeat(HEAD_OVER_CAP_BYTES)}`;
  const fields = [FIELD_HOST, pad];
  return expect_refusal(ctx, head("GET", PATH_ECHO, fields), 431);
}

async function case_content_length_echo(ctx) {
  const fields = [FIELD_HOST, `${FIELD_LENGTH}: 2`, FIELD_CLOSE];
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, `${head("POST", PATH_ECHO, fields)}hi`);
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    const status = Wire.status_of(answer.head);
    if (status !== 200) {
      return `status ${status}`;
    }
    if (answer.body.toString() !== "hi") {
      return `body ${JSON.stringify(answer.body.toString())}`;
    }
    return null;
  });
}

async function case_content_length_repeated(ctx) {
  const fields = [
    FIELD_HOST,
    `${FIELD_LENGTH}: 3`,
    `${FIELD_LENGTH}: 3`,
  ];
  const request = `${head("POST", PATH_ECHO, fields)}abc`;
  return expect_refusal(ctx, request, 400);
}

async function case_content_length_invalid(ctx) {
  const fields = [FIELD_HOST, `${FIELD_LENGTH}: -1`];
  return expect_refusal(ctx, head("POST", PATH_ECHO, fields), 400);
}

async function case_content_length_eof(ctx) {
  return with_socket(ctx, async (sock) => {
    const fields = [FIELD_HOST, `${FIELD_LENGTH}: 3`];
    await Wire.send(sock, `${head("POST", PATH_ECHO, fields)}ab`);
    sock.end();
    const answer = await Wire.read_to_eof(sock, null, ctx.timeout_ms);
    return expect_status(answer, 400);
  });
}

async function case_body_cap(ctx) {
  const fields = [FIELD_HOST, `${FIELD_LENGTH}: ${BODY_OVER_CAP_BYTES}`];
  const body = "B".repeat(4096);
  const request = `${head("POST", PATH_ECHO, fields)}${body}`;
  return with_socket(ctx, async (sock) => {
    try {
      await Wire.send(sock, request);
    } catch (_error) {
      // The server answered 413 from the head and closed the
      // connection before the body finished writing.
    }
    const head = await Wire.read_head(sock, ctx.timeout_ms);
    if (Wire.status_of(head) !== 413) {
      return `status ${Wire.status_of(head)}`;
    }
    const tail = await Wire.read_to_eof(sock, null, ctx.timeout_ms);
    if (!tail.closed) {
      return "connection stayed open";
    }
    return null;
  });
}

async function case_transfer_encoding_with_length(ctx) {
  const fields = [FIELD_HOST, `${FIELD_LENGTH}: 3`, FIELD_CHUNKED];
  const request = `${head("POST", PATH_ECHO, fields)}3\r\nabc\r\n0\r\n\r\n`;
  return expect_refusal(ctx, request, 400);
}

async function case_transfer_encoding_no_chunked(ctx) {
  const fields = [FIELD_HOST, "Transfer-Encoding: gzip"];
  return expect_refusal(ctx, head("POST", PATH_ECHO, fields), 400);
}

async function case_chunked_extension(ctx) {
  const fields = [FIELD_HOST, FIELD_CHUNKED];
  const body = "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n";
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, `${head("POST", PATH_ECHO, fields)}${body}`);
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    const status = Wire.status_of(answer.head);
    if (status !== 200) {
      return `status ${status}`;
    }
    if (answer.body.toString() !== "Wikipedia") {
      return `body ${JSON.stringify(answer.body.toString())}`;
    }
    return null;
  });
}

async function case_chunked_trailing_octet(ctx) {
  const fields = [FIELD_HOST, FIELD_CHUNKED];
  const request = `${head("POST", PATH_ECHO, fields)}4\r\nWiki\r\n0\r\n\r\nX`;
  return expect_refusal(ctx, request, 400);
}

async function case_keep_alive(ctx) {
  return with_socket(ctx, async (sock) => {
    let over = null;
    for (let count = 0; count < 2; count += 1) {
      await Wire.send(sock, head("GET", PATH_ECHO, [FIELD_HOST]));
      const answer = await Wire.read_response(sock, over, ctx.timeout_ms);
      over = answer.over;
      const status = Wire.status_of(answer.head);
      if (status !== 200) {
        return `request ${count} status ${status}`;
      }
    }
    return null;
  });
}

async function case_connection_close(ctx) {
  const fields = [FIELD_HOST, FIELD_CLOSE];
  return expect_refusal(ctx, head("GET", PATH_ECHO, fields), 200);
}

async function case_keep_alive_list(ctx) {
  return with_socket(ctx, async (sock) => {
    let over = null;
    for (let count = 0; count < 2; count += 1) {
      await Wire.send(sock, `GET ${PATH_ECHO} HTTP/1.0\r\nHost: x\r\nConnection: keep-alive, Upgrade\r\n\r\n`);
      const answer = await Wire.read_response(sock, over, ctx.timeout_ms);
      over = answer.over;
      const status = Wire.status_of(answer.head);
      if (status !== 200) {
        return `request ${count} status ${status}`;
      }
    }
    return null;
  });
}

async function case_close_list(ctx) {
  const fields = [FIELD_HOST, "Connection: x, close"];
  return expect_refusal(ctx, head("GET", PATH_ECHO, fields), 200);
}

async function case_close_wins_list(ctx) {
  const request = "GET /echo HTTP/1.0\r\nHost: x\r\nConnection: close, keep-alive\r\n\r\n";
  return expect_refusal(ctx, request, 200);
}

async function case_force_close(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("GET", "/force-close", [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 200) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    if (!Wire.has_header(answer.head, "connection", "close")) {
      return "no Connection: close";
    }
    const tail = await Wire.read_to_eof(sock, answer.over, ctx.timeout_ms);
    if (!tail.closed) {
      return "stayed open";
    }
    return null;
  });
}

async function case_pipelining(ctx) {
  const fields = [FIELD_HOST, `${FIELD_LENGTH}: 2`];
  const one = `${head("POST", PATH_ECHO, fields)}hi`;
  const two = `${head("POST", PATH_ECHO, [...fields, FIELD_CLOSE])}hi`;
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, `${one}${two}`);
    const first = await Wire.read_response(sock, null, ctx.timeout_ms);
    const second = await Wire.read_response(sock, first.over, ctx.timeout_ms);
    if (Wire.status_of(first.head) !== 200) {
      return `first status ${Wire.status_of(first.head)}`;
    }
    if (Wire.status_of(second.head) !== 200) {
      return `second status ${Wire.status_of(second.head)}`;
    }
    if (first.body.toString() !== "hi") {
      return `first body ${JSON.stringify(first.body.toString())}`;
    }
    if (second.body.toString() !== "hi") {
      return `second body ${JSON.stringify(second.body.toString())}`;
    }
    return null;
  });
}

async function case_upgrade(ctx) {
  const fields = [
    FIELD_HOST,
    FIELD_UPGRADE,
    FIELD_WEBSOCKET,
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
  ];
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, `${head("GET", PATH_UP, fields)}rest-bytes`);
    const answer = await Wire.read_to_eof(sock, null, ctx.timeout_ms);
    const status = Wire.status_of(answer.bytes);
    if (status !== 101) {
      return `status ${status}`;
    }
    if (!Wire.has_header(answer.bytes, "upgrade", "websocket")) {
      return "no Upgrade: websocket";
    }
    if (!answer.bytes.toString("latin1").endsWith("rest-bytes")) {
      return "rest bytes lost";
    }
    return null;
  });
}

async function case_upgrade_after_refusal(ctx) {
  const upgrade = [FIELD_HOST, FIELD_UPGRADE, FIELD_WEBSOCKET];
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("GET", PATH_REFUSE, [FIELD_HOST]));
    const first = await Wire.read_response(sock, null, ctx.timeout_ms);
    const refused = Wire.status_of(first.head);
    if (refused !== 200) {
      return `refused status ${refused}`;
    }
    await Wire.send(sock, `${head("GET", PATH_UP, upgrade)}rest2`);
    const second = await Wire.read_to_eof(sock, first.over, ctx.timeout_ms);
    const upgraded = Wire.status_of(second.bytes);
    if (upgraded !== 101) {
      return `upgrade status ${upgraded}`;
    }
    if (!second.bytes.toString("latin1").endsWith("rest2")) {
      return "rest bytes lost";
    }
    return null;
  });
}

async function case_response_splitting(ctx) {
  const fields = [FIELD_HOST, FIELD_UPGRADE, FIELD_WEBSOCKET];
  const bytes = await ask_head(ctx, head("GET", PATH_SPLIT, fields));
  const status = Wire.status_of(bytes);
  if (status !== 500) {
    return `status ${status}`;
  }
  if (bytes.toString("latin1").toLowerCase().includes("x-split")) {
    return "injected field leaked";
  }
  return null;
}

async function case_absolute_form(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("GET", "http://x/echo", [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 200) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    return null;
  });
}

async function case_asterisk_form(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("OPTIONS", "*", [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 200) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    return null;
  });
}

async function case_authority_form(ctx) {
  const request = head("CONNECT", "example.com:443", [FIELD_HOST]);
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, request);
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 200) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    return null;
  });
}

async function case_method_invalid(ctx) {
  const request = `GE@T ${PATH_ECHO} HTTP/1.1\r\n${FIELD_HOST}\r\n\r\n`;
  return expect_refusal(ctx, request, 400);
}

async function case_method_unknown(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("FOO", PATH_ECHO, [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 501) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    return null;
  });
}

async function case_version_unsupported(ctx) {
  const request = `GET ${PATH_ECHO} HTTP/2.0\r\n${FIELD_HOST}\r\n\r\n`;
  return expect_refusal(ctx, request, 505);
}

async function case_version_bad(ctx) {
  const request = `GET ${PATH_ECHO} HTP/1.1\r\n${FIELD_HOST}\r\n\r\n`;
  return expect_refusal(ctx, request, 400);
}

async function case_head_no_body(ctx) {
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("HEAD", PATH_ECHO, [FIELD_HOST]));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 200) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    if (answer.body.length !== 0) {
      return `body ${answer.body.length} bytes`;
    }
    return null;
  });
}

async function case_length_zero(ctx) {
  const fields = [FIELD_HOST, `${FIELD_LENGTH}: 0`];
  return with_socket(ctx, async (sock) => {
    await Wire.send(sock, head("POST", PATH_ECHO, fields));
    const answer = await Wire.read_response(sock, null, ctx.timeout_ms);
    if (Wire.status_of(answer.head) !== 200) {
      return `status ${Wire.status_of(answer.head)}`;
    }
    return null;
  });
}

async function case_te_order(ctx) {
  const fields = [FIELD_HOST, "Transfer-Encoding: chunked, gzip"];
  return expect_refusal(ctx, head("POST", PATH_ECHO, fields), 400);
}

async function case_chunk_invalid(ctx) {
  const fields = [FIELD_HOST, FIELD_CHUNKED];
  const request = `${head("POST", PATH_ECHO, fields)}ZZ\r\n\r\n`;
  return expect_refusal(ctx, request, 400);
}

/**
 * The case bodies, by short name. The suite module wires them into the
 * group tree.
 */
export const CASES = {
  request_line: case_request_line,
  status_line: case_status_line,
  http_10: case_http_10,
  http_10_close: case_http_10_close,
  absolute_form: case_absolute_form,
  asterisk_form: case_asterisk_form,
  authority_form: case_authority_form,
  method_invalid: case_method_invalid,
  method_unknown: case_method_unknown,
  version_unsupported: case_version_unsupported,
  version_bad: case_version_bad,
  head_no_body: case_head_no_body,
  host_missing: case_host_missing,
  host_repeated: case_host_repeated,
  host_empty: case_host_empty,
  field_space: case_field_space_before_colon,
  head_cap: case_head_cap,
  length_echo: case_content_length_echo,
  length_zero: case_length_zero,
  length_repeated: case_content_length_repeated,
  length_invalid: case_content_length_invalid,
  length_eof: case_content_length_eof,
  body_cap: case_body_cap,
  te_with_length: case_transfer_encoding_with_length,
  te_no_chunked: case_transfer_encoding_no_chunked,
  te_order: case_te_order,
  chunked_extension: case_chunked_extension,
  chunked_trailing: case_chunked_trailing_octet,
  chunked_invalid: case_chunk_invalid,
  keep_alive: case_keep_alive,
  close: case_connection_close,
  pipelining: case_pipelining,
  keep_alive_list: case_keep_alive_list,
  close_list: case_close_list,
  close_wins_list: case_close_wins_list,
  force_close: case_force_close,
  upgrade: case_upgrade,
  upgrade_after_refusal: case_upgrade_after_refusal,
  response_splitting: case_response_splitting,
};
