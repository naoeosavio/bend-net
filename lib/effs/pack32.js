// Pack
// ====

// Packs the byte list into words of four bytes (big-endian inside the
// word, the tail word left-aligned) and answers the word list with
// the exact byte count. The buffered H1 lanes pack each received
// chunk once here instead of walking the bytes again in Bend.
function pack32(bs, k) {
  const bytes = [];
  for (let xs = bs; xs.$ === "Con"; xs = xs.tail) {
    bytes.push(Number(xs.head) & 255);
  }
  const n = bytes.length;
  const groups = Math.ceil(n / 4);
  let out = { $: "Nil" };
  for (let g = groups - 1; g >= 0; g -= 1) {
    const base = g * 4;
    const rem = n - base;
    let v = 0;
    for (let j = 0; j < rem && j < 4; j += 1) {
      v = (v << 8) | bytes[base + j];
    }
    if (rem < 4) {
      v <<= 8 * (4 - rem);
    }
    out = { $: "Con", head: v >>> 0, tail: out };
  }
  return io_tup(out, n);
}
