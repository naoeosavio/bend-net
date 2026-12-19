// Buffer
// ======

let buf_live_cores = 0;

function buf_new() {
  const core = { refs: 1, len: 0, data: new Uint8Array(0) };
  buf_live_cores += 1;
  return { core: core, off: 0, len: 0 };
}

function buf_push(buf, words, len, packed) {
  if (!buf || !buf.core || buf.off !== 0 || buf.len !== buf.core.len) {
    return buf;
  }
  const core = buf.core;
  const n = Number(len) >>> 0;
  const is_packed = packed && (packed.$ === "True" || packed === true);
  const head = buf.len;
  const need = head + n;
  if (need > core.data.length) {
    let cap = core.data.length === 0 ? 64 : core.data.length;
    while (cap < need) {
      cap *= 2;
    }
    const next = new Uint8Array(cap);
    next.set(core.data.subarray(0, head));
    core.data = next;
  }
  let done = 0;
  let xs = words;
  while (xs && xs.$ === "Con") {
    const word = Number(xs.head) >>> 0;
    xs = xs.tail;
    if (done >= n) {
      continue;
    }
    if (!is_packed) {
      core.data[head + done] = word & 255;
      done += 1;
    } else if (done + 4 <= n) {
      core.data[head + done] = (word >>> 24) & 255;
      core.data[head + done + 1] = (word >>> 16) & 255;
      core.data[head + done + 2] = (word >>> 8) & 255;
      core.data[head + done + 3] = word & 255;
      done += 4;
    } else {
      const rem = n - done;
      if (rem >= 1) {
        core.data[head + done] = (word >>> 24) & 255;
      }
      if (rem >= 2) {
        core.data[head + done + 1] = (word >>> 16) & 255;
      }
      if (rem >= 3) {
        core.data[head + done + 2] = (word >>> 8) & 255;
      }
      done += rem;
    }
  }
  core.len = head + done;
  buf.len = core.len;
  return buf;
}

function buf_len(buf) {
  const n = buf ? Number(buf.len) : 0;
  return io_tup(buf, n);
}

function buf_slice(buf, off, len) {
  if (!buf || !buf.core) {
    return io_tup(buf, buf);
  }
  const start = Math.min(Number(off) >>> 0, buf.len);
  const n = Math.min(Number(len) >>> 0, buf.len - start);
  buf.core.refs += 1;
  const s = { core: buf.core, off: buf.off + start, len: n };
  return io_tup(buf, s);
}

function buf_peek(buf, off) {
  const at = Number(off) >>> 0;
  let got = 0;
  if (buf && buf.core && at < buf.len) {
    got = buf.core.data[buf.off + at];
  }
  return io_tup(buf, got);
}

function buf_read(buf, off, len) {
  let start = 0;
  let n = 0;
  if (buf && buf.core) {
    start = Math.min(Number(off) >>> 0, buf.len);
    n = Math.min(Number(len) >>> 0, buf.len - start);
  }
  let xs = { $: "Nil" };
  for (let i = n - 1; i >= 0; i -= 1) {
    const b = buf.core.data[buf.off + start + i];
    xs = { $: "Con", head: b, tail: xs };
  }
  return io_tup(buf, xs);
}

function buf_release(buf) {
  if (buf && buf.core) {
    const core = buf.core;
    buf.core = null;
    core.refs -= 1;
    if (core.refs === 0) {
      core.data = new Uint8Array(0);
      buf_live_cores -= 1;
    }
  }
  return { $: "Unit" };
}

function buf_live() {
  return buf_live_cores;
}
