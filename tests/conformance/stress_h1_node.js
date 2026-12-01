// stress_h1_node: the reference H1 server of h1spec_compare.sh. It
// answers the same routes as examples/http1/stress_h1.bend with the
// node:http server, so a case that fails here too points at the prober
// or at the rule, not at a server choice.
import http, { validateHeaderValue } from "node:http";

const DEFAULT_PORT = 18962;
const PATH_ECHO = "/echo";
const PATH_UP = "/up";
const PATH_REFUSE = "/refuse";
const PATH_FORCE_CLOSE = "/force-close";
const PATH_SPLIT = "/split";
const HEAD_101 = "HTTP/1.1 101 Switching Protocols\r\n" +
  "Upgrade: websocket\r\n" +
  "Connection: Upgrade\r\n" +
  "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
const BARE_500 = "HTTP/1.1 500 Internal Server Error\r\n" +
  "Content-Length: 0\r\n\r\n";
// The value the split route wants in its 101. It holds a CRLF, so a
// naive write would start a second response.
const SPLIT_VALUE = "v\r\nx-split: 1";
const HEAD_SPLIT = "HTTP/1.1 101 Switching Protocols\r\n" +
  `x-echo: ${SPLIT_VALUE}\r\n\r\n`;

/**
 * Answers one request with an empty body.
 *
 * @param {http.ServerResponse} res - The response.
 * @param {number} status - The status code.
 * @returns {void}
 */
function answer_empty(res, status) {
  res.writeHead(status, { "content-length": "0" });
  res.end();
}

/**
 * Answers one request with the request body.
 *
 * @param {http.IncomingMessage} req - The request.
 * @param {http.ServerResponse} res - The response.
 * @returns {void}
 */
function answer_echo(req, res) {
  if (req.method === "HEAD") {
    res.writeHead(200, { "content-length": "0" });
    res.end();
    return;
  }
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    res.writeHead(200, { "content-length": String(body.length) });
    res.end(body);
  });
}

/**
 * Gives the path of a request target.
 *
 * @param {string} url - The raw request target.
 * @returns {string} - The origin-form path.
 */
function target_path(url) {
  if (url === "*") {
    return "*";
  }
  if (url.startsWith("http://") || url.startsWith("https://")) {
    const cut = url.indexOf("://") + 3;
    const slash = url.indexOf("/", cut);
    if (slash === -1) {
      return "/";
    }
    return url.slice(slash);
  }
  return url;
}

const KNOWN = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "DELETE",
  "CONNECT",
  "OPTIONS",
  "TRACE",
  "PATCH",
]);

/**
 * Answers the split route: the route wants a 101 whose field value
 * holds a CRLF. node's header API rejects such a value, so the lane
 * answers a bare 500, as the Bend lane does. If node accepted the
 * value, the fixture would send the split, and the case would see it.
 *
 * @param {import("node:net").Socket} socket - The raw socket.
 * @returns {void}
 */
function answer_split(socket) {
  try {
    validateHeaderValue("x-echo", SPLIT_VALUE);
  } catch (_error) {
    socket.end(BARE_500);
    return;
  }
  socket.end(HEAD_SPLIT);
}

/**
 * Answers the 101 lane: writes the upgrade head, echoes the bytes that
 * came with the request, and closes. The echo is the rest-lane proof
 * of the Bend fixture.
 *
 * @param {http.IncomingMessage} req - The upgrade request.
 * @param {import("node:net").Socket} socket - The raw socket.
 * @param {Buffer} head - The bytes read past the request head.
 * @returns {void}
 */
function answer_upgrade(req, socket, head) {
  if (req.url === PATH_SPLIT) {
    answer_split(socket);
    return;
  }
  if (req.url !== PATH_UP) {
    socket.destroy();
    return;
  }
  socket.write(HEAD_101);
  if (head.length > 0) {
    socket.end(head);
  } else {
    socket.once("data", (chunk) => socket.end(chunk));
  }
}

const server = http.createServer((req, res) => {
  if (!KNOWN.has(req.method)) {
    answer_empty(res, 501);
    return;
  }
  const path = target_path(req.url ?? "/");
  if (path === PATH_ECHO) {
    answer_echo(req, res);
  } else if (path === "*") {
    if (req.method === "OPTIONS") {
      answer_empty(res, 200);
    } else {
      answer_empty(res, 400);
    }
  } else if (req.method === "CONNECT") {
    answer_empty(res, 200);
  } else if (path === PATH_FORCE_CLOSE) {
    res.setHeader("Connection", "close");
    res.end("x");
  } else if (path === PATH_REFUSE) {
    answer_empty(res, 200);
  } else {
    answer_empty(res, 404);
  }
});

server.on("connect", (req, socket) => {
  socket.end("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
});

server.on("upgrade", answer_upgrade);

server.on("error", (error) => {
  console.log(`ERROR ${error.message}`);
  process.exitCode = 1;
});

const port = Number(process.argv[2] ?? DEFAULT_PORT);
server.listen(port, () => {
  console.log(`LISTEN stress_h1_node ${port}`);
});
