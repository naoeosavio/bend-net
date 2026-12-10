// TCP
// ===

// The bytes packed four per List cell, big-endian inside the word (so the
// stream order survives a walk of the words). Four times fewer cells than
// recv_bytes, which is where the memory and the walk time go. A trailing
// 1..3 bytes form the first cell, left-aligned (0 padded right).
static Term recv_packed_pack(Env e, IoWork* w) {
  Term r;
  if (w->code) {
    r = io_fail(e, w->code, NULL);
  } else {
    Term xs = term_pak(CID_NIL, 0);
    uint8_t* b = (uint8_t*)w->data;
    u64 i = w->size;
    while (i >= 4) {
      i -= 4;
      u32 v = ((u32)b[i] << 24) | ((u32)b[i + 1] << 16) | ((u32)b[i + 2] << 8) | (u32)b[i + 3];
      xs = io_node(e, CID_CON, v, xs);
    }
    if (i > 0) {
      u32 v = 0;
      u64 j;
      for (j = 0; j < i; j += 1) {
        v = (v << 8) | (u32)b[j];
      }
      xs = io_node(e, CID_CON, v, xs);
    }
    r = io_done(e, xs);
  }
  free(w->data);
  return io_tup(e, io_hand(w->hand), r);
}

static Term recv_packed_more(Env e, IoWork* w) {
  int fd  = (int)w->hand;
  w->size = io_sys_end(w, recv(fd, w->data, (size_t)w->made, 0));
  return w->code == EAGAIN ? io_wait_on(w, fd, POLLIN, 0, recv_packed_more)
    : recv_packed_pack(e, w);
}

Term recv_packed_run(Env e, Term* f, IoWork* w) {
  w->hand = (intptr_t)io_hand_v(f[0]);
  w->made = f[1] < INT32_MAX ? (intptr_t)f[1] : INT32_MAX;
  w->data = io_mem(malloc((size_t)w->made + 1));
  return recv_packed_more(e, w);
}

static void __attribute__((constructor)) recv_packed_use(void) {
  io_eff(CID_RECV_PACKED, recv_packed_run, IO_READ);
}
