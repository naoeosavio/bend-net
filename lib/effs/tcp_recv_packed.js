// TCP
// ===

// The loop parked the request until the socket was readable; a recv that
// still finds nothing (the socket is non-blocking) parks again.
function recv_packed(socket, max, k) {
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
    let xs = { $: "Nil" };
    let i = n;
    while (i >= 4) {
      i -= 4;
      let v = (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3];
      xs = { $: "Con", head: v >>> 0, tail: xs };
    }
    if (i > 0) {
      let v = 0;
      for (let j = 0; j < i; j += 1) { v = (v << 8) | b[j]; }
      xs = { $: "Con", head: v >>> 0, tail: xs };
    }
    return io_tup(socket, io_done(xs));
  };
  return go();
}

function recv_packed_need() {
  return { read: true };
}
