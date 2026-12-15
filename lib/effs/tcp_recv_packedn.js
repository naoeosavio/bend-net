// TCP
// ===

// One recv of at most max bytes, packed four per cell (big-endian,
// groups aligned from the first byte, the tail word left-aligned),
// answering the word list with the exact byte count.
function recv_packedn(socket, max, k) {
  const sys = io_sys();
  const fd = socket;
  const b = new Uint8Array(Math.max(Number(max), 1));
  const again = sys.mac ? 35 : 11;
  const go = () => {
    const n = Number(sys.recv(fd, sys.ptr(b), Number(max), 0));
    if (n < 0) {
      const code = sys.errno();
      if (code === again) {
        io_park_on(fd, false, k, go);
        return undefined;
      }
      return io_tup(socket, io_fail(code));
    }
    const groups = Math.ceil(n / 4);
    let xs = { $: "Nil" };
    for (let g = groups - 1; g >= 0; g -= 1) {
      const base = g * 4;
      const rem = n - base;
      let v = 0;
      for (let j = 0; j < rem && j < 4; j += 1) {
        v = (v << 8) | b[base + j];
      }
      if (rem < 4) {
        v <<= 8 * (4 - rem);
      }
      xs = { $: "Con", head: v >>> 0, tail: xs };
    }
    return io_tup(socket, io_done(io_tup(xs, n)));
  };
  return go();
}

function recv_packedn_need() {
  return { read: true };
}
