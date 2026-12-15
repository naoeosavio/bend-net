// Pack
// ====

// Packs a byte list into words of four bytes (big-endian inside the
// word, the tail word left-aligned) and answers the word list with
// the exact byte count. The buffered H1 lanes pack each received
// chunk once, in C, instead of walking the bytes again in Bend. A
// value past 255 keeps its low byte, like the byte effects.
static Term pack32_words(Env e, uint8_t* b, u64 n) {
  Term xs = term_pak(CID_NIL, 0);
  u64 groups = (n + 3) / 4;
  u64 g = groups;
  while (g > 0) {
    g -= 1;
    u64 base = g * 4;
    u64 rem = n - base;
    u32 v = 0;
    u64 j;
    for (j = 0; j < rem && j < 4; j += 1) {
      v = (v << 8) | (u32)b[base + j];
    }
    if (rem < 4) {
      v <<= 8 * (4 - rem);
    }
    xs = io_node(e, CID_CON, v, xs);
  }
  return xs;
}

Term pack32_run(Env e, Term* f, IoWork* w) {
  u64 cap = 64;
  u64 size = 0;
  uint8_t* data = io_mem(malloc(cap));
  Term xs = f[0];
  while (term_aux(xs) == CID_CON) {
    Term fb[2];
    spare_free(e, cls_fit(2), ctr_take(e, xs, 2, fb));
    if (size + 1 > cap) {
      while (size + 1 > cap) { cap *= 2; }
      data = io_mem(realloc(data, cap));
    }
    data[size++] = (uint8_t)fb[0];
    xs = fb[1];
  }
  Term words = pack32_words(e, data, size);
  free(data);
  return io_tup(e, words, (Term)size);
}

static void __attribute__((constructor)) pack32_use(void) {
  io_eff(CID_PACK32, pack32_run, 0);
}
