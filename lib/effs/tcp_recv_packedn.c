// TCP
// ===

// One recv of at most max bytes, packed four per cell (big-endian,
// groups aligned from the first byte, the tail word left-aligned),
// answering the word list with the exact byte count. The count
// matters: recv_packed alone cannot tell a short read of 101 bytes
// from one of 104. The buffered H1 accumulator rides this lane so
// no byte list is ever built for a body chunk.
static Term recv_packedn_pack(Env e, IoWork* w) {
  Term r;
  if (w->code) {
    r = io_fail(e, w->code, NULL);
  } else {
    Term xs = term_pak(CID_NIL, 0);
    uint8_t* b = (uint8_t*)w->data;
    u64 n = w->size;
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
    r = io_done(e, io_tup(e, xs, (Term)n));
  }
  free(w->data);
  return io_tup(e, io_hand(w->hand), r);
}

static Term recv_packedn_more(Env e, IoWork* w) {
  int fd  = (int)w->hand;
  w->size = io_sys_end(w, recv(fd, w->data, (size_t)w->made, 0));
  return w->code == EAGAIN ? io_wait_on(w, fd, POLLIN, 0, recv_packedn_more)
    : recv_packedn_pack(e, w);
}

Term recv_packedn_run(Env e, Term* f, IoWork* w) {
  w->hand = (intptr_t)io_hand_v(f[0]);
  w->made = f[1] < INT32_MAX ? (intptr_t)f[1] : INT32_MAX;
  w->data = io_mem(malloc((size_t)w->made + 1));
  return recv_packedn_more(e, w);
}

static void __attribute__((constructor)) recv_packedn_use(void) {
  io_eff(CID_RECV_PACKEDN, recv_packedn_run, IO_READ);
}
