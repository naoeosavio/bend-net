// h1spec_wire: the raw TCP and parse leaves of the H1 prober.
// The prober sends bytes that a normal client never sends, so it owns
// the socket and parses the head by hand. No http module is used.
import net from "node:net";

/**
 * Opens one raw TCP connection.
 *
 * @param {string} host - The server address.
 * @param {number} port - The server port.
 * @param {number} timeout_ms - The connection timeout.
 * @returns {Promise<net.Socket>} - The connected socket.
 */
export function connect(host, port, timeout_ms) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: host, port: port });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error("connect timeout"));
    }, timeout_ms);
    sock.once("connect", () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

/**
 * Sends text and waits until the socket accepts the bytes.
 *
 * @param {net.Socket} sock - The open socket.
 * @param {string} text - The bytes to send.
 * @returns {Promise<void>} - Resolves when the bytes are sent.
 */
export function send(sock, text) {
  return new Promise((resolve, reject) => {
    sock.write(text, (error) => {
      if (error) {
        reject(error);
      } else {
        resolve();
      }
    });
  });
}

/**
 * Reads one head: the bytes up to and including the blank line.
 *
 * @param {net.Socket} sock - The open socket.
 * @param {number} timeout_ms - The read timeout.
 * @returns {Promise<Buffer>} - The bytes read, with any overread kept.
 */
export function read_head(sock, timeout_ms) {
  return new Promise((resolve, reject) => {
    let acc = Buffer.alloc(0);
    let timer = null;
    const stop = () => {
      clearTimeout(timer);
      sock.off("data", on_data);
      sock.off("error", on_error);
      sock.off("close", on_close);
    };
    const on_data = (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      if (acc.includes("\r\n\r\n")) {
        stop();
        resolve(acc);
      } else {
        // The blank line did not arrive. Keep reading.
      }
    };
    const on_error = (error) => {
      stop();
      reject(error);
    };
    const on_close = () => {
      stop();
      reject(new Error("closed before the head ended"));
    };
    timer = setTimeout(() => {
      stop();
      sock.destroy();
      reject(new Error("head timeout"));
    }, timeout_ms);
    sock.on("data", on_data);
    sock.once("error", on_error);
    sock.once("close", on_close);
  });
}

/**
 * Reads the next chunk of bytes, or an empty buffer when the peer ends
 * the connection.
 *
 * @param {net.Socket} sock - The open socket.
 * @param {number} timeout_ms - The read timeout.
 * @returns {Promise<Buffer>} - The bytes, or an empty buffer at the end.
 */
function read_chunk(sock, timeout_ms) {
  return new Promise((resolve, reject) => {
    let timer = null;
    const stop = () => {
      clearTimeout(timer);
      sock.off("data", on_data);
      sock.off("error", on_error);
      sock.off("close", on_close);
    };
    const on_data = (chunk) => {
      stop();
      resolve(chunk);
    };
    const on_error = (error) => {
      stop();
      reject(error);
    };
    const on_close = () => {
      stop();
      resolve(Buffer.alloc(0));
    };
    timer = setTimeout(() => {
      stop();
      reject(new Error("body timeout"));
    }, timeout_ms);
    sock.once("data", on_data);
    sock.once("error", on_error);
    sock.once("close", on_close);
  });
}

/**
 * Reads until the peer ends the connection or the timeout fires.
 *
 * @param {net.Socket} sock - The open socket.
 * @param {Buffer|null} seed - The bytes read before this call.
 * @param {number} timeout_ms - The read timeout.
 * @returns {Promise<{bytes: Buffer, closed: boolean}>} - The bytes and
 *   the end flag. The flag is true when the peer ended the connection.
 */
export function read_to_eof(sock, seed, timeout_ms) {
  return new Promise((resolve) => {
    let acc = seed === null ? Buffer.alloc(0) : seed;
    let is_done = false;
    let timer = null;
    const finish = (is_closed) => {
      if (is_done) {
        return;
      }
      is_done = true;
      clearTimeout(timer);
      sock.off("data", on_data);
      resolve({ bytes: acc, closed: is_closed });
    };
    const on_data = (chunk) => {
      acc = Buffer.concat([acc, chunk]);
    };
    timer = setTimeout(() => finish(false), timeout_ms);
    sock.on("data", on_data);
    sock.once("end", () => finish(true));
    sock.once("close", () => finish(true));
    sock.once("error", () => finish(true));
  });
}

/**
 * Reads the status code of a message that starts with a status line.
 *
 * @param {Buffer} bytes - The message bytes.
 * @returns {number} - The status code, or -1 when the bytes have none.
 */
export function status_of(bytes) {
  const found = bytes.toString("latin1").match(/^HTTP\/1\.[01] (\d{3})/);
  if (found === null) {
    return -1;
  }
  return Number(found[1]);
}

/**
 * Checks one field line of a message.
 *
 * @param {Buffer} bytes - The message bytes.
 * @param {string} name - The field name.
 * @param {string} want - The wanted part of the field value.
 * @returns {boolean} - True when the field line is present.
 */
export function has_header(bytes, name, want) {
  const prefix = `${name.toLowerCase()}:`;
  return bytes
    .toString("latin1")
    .split("\r\n")
    .some((line) => {
      const lower = line.toLowerCase();
      if (!lower.startsWith(prefix)) {
        return false;
      }
      return lower.slice(prefix.length).includes(want.toLowerCase());
    });
}

/**
 * Reads one head-framed answer: the head, then the body bytes that
 * Content-Length names.
 *
 * @param {net.Socket} sock - The open socket.
 * @param {Buffer|null} over - The bytes read before this call.
 * @param {number} timeout_ms - The read timeout.
 * @returns {Promise<{head: Buffer, body: Buffer, over: Buffer}>} - The
 *   head, the body, and the bytes after the body.
 */
export async function read_response(sock, over, timeout_ms) {
  const first = over === null || over.length === 0
    ? await read_head(sock, timeout_ms)
    : over;
  const split = first.indexOf("\r\n\r\n");
  if (split === -1) {
    throw new Error("no blank line ends the head");
  }
  const head = first.subarray(0, split + 4);
  let rest = first.subarray(split + 4);
  const found = head.toString("latin1").match(/content-length:\s*(\d+)/i);
  const length = found === null ? 0 : Number(found[1]);
  while (rest.length < length) {
    const chunk = await read_chunk(sock, timeout_ms);
    if (chunk.length === 0) {
      break;
    }
    rest = Buffer.concat([rest, chunk]);
  }
  return {
    head: head,
    body: rest.subarray(0, length),
    over: rest.subarray(length),
  };
}

/**
 * Closes the socket without a close handshake.
 *
 * @param {net.Socket} sock - The socket to close.
 * @returns {void}
 */
export function close(sock) {
  sock.destroy();
}
