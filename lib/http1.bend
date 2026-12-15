import Base
import ./http.bend as HTTP
import ./tcp.bend as TCP
import ./tls.bend as TLS

def x_h1.low_code.is_up(+code: U32, up: Bool) -> U32:
  match up:
    case True{}:
      (code + 32 : U32)
    case False{}:
      code

def x_h1.low_code(+code: U32) -> U32:
  x_h1.low_code.is_up(code, Bool.and(U32.is_ge(code, 65), U32.is_le(code, 90)))

def x_h1.eq_ci.go(+a: String, +b: String, acc: Bool) -> Bool:
  match a b:
    case SNil{} SNil{}:
      acc
    case SCon{+h1, +t1} SCon{+h2, +t2}:
      x_h1.eq_ci.go(t1, t2, Bool.and(acc, U32.is_eq(x_h1.low_code(Char.to_u32(h1)), x_h1.low_code(Char.to_u32(h2)))))
    case _ _:
      False{}

def x_h1.eq_ci(+a: String, +b: String) -> Bool:
  x_h1.eq_ci.go(a, b, True{})

def x_h1.name_is.go(+s: String, +w: String, acc: Bool) -> Bool:
  match s w:
    case SNil{} SNil{}:
      acc
    case SCon{+h1, +t1} SCon{+h2, +t2}:
      x_h1.name_is.go(t1, t2, Bool.and(acc, U32.is_eq(x_h1.low_code(Char.to_u32(h1)), Char.to_u32(h2))))
    case _ _:
      False{}

def x_h1.name_is(+s: String, +w: String) -> Bool:
  x_h1.name_is.go(s, w, True{})

def x_h1.bad_char.go(s: String, bad: Bool) -> Bool:
  match s:
    case SNil{}:
      bad
    case SCon{+h, +t}:
      +c = Char.to_u32(h)
      x_h1.bad_char.go(t, Bool.or(bad, Bool.or(U32.is_eq(c, 13), Bool.or(U32.is_eq(c, 10), U32.is_eq(c, 0)))))

def x_h1.bad_char(+s: String) -> Bool:
  x_h1.bad_char.go(s, False{})

def x_h1.bad_hdr(+h: HTTP.Hdr) -> Bool:
  match h:
    case HTTP.Hdr{+n, +v}:
      Bool.or(x_h1.bad_char(n), x_h1.bad_char(v))

def x_h1.bad_hdrs.go(+hs: List<&2, HTTP.Hdr>, acc: Bool) -> Bool:
  match hs:
    case Nil{}:
      acc
    case h <> t:
      x_h1.bad_hdrs.go(t, Bool.or(acc, x_h1.bad_hdr(h)))

def x_h1.bad_hdrs(hs: List<&2, HTTP.Hdr>) -> Bool:
  x_h1.bad_hdrs.go(hs, False{})

def x_h1.bad_req(+method: String, +path: String, +host: String, hs: List<&2, HTTP.Hdr>) ->
  Bool:
  Bool.or(x_h1.bad_char(method),
    Bool.or(x_h1.bad_char(path),
      Bool.or(x_h1.bad_char(host), x_h1.bad_hdrs(hs))))

def x_h1.forbidden(+name: String) -> Bool:
  Bool.or(String.starts_with(name, ":"),
    Bool.or(x_h1.eq_ci(name, "host"),
      Bool.or(x_h1.eq_ci(name, "connection"),
        Bool.or(x_h1.eq_ci(name, "content-length"),
          Bool.or(x_h1.eq_ci(name, "transfer-encoding"),
            Bool.or(x_h1.eq_ci(name, "upgrade"), x_h1.eq_ci(name, "keep-alive")))))))

def x_h1.opt_has.go(vs: List<&2, String>, +want: String, acc: Bool) -> Bool:
  match vs:
    case Nil{}:
      acc
    case +o <> t:
      x_h1.opt_has.go(t, want, Bool.or(acc, x_h1.eq_ci(String.trim(o), want)))

def x_h1.opt_has(+v: String, +want: String) -> Bool:
  x_h1.opt_has.go(String.split(v, ','), want, False{})

def x_h1.conn_has.hit(is_conn: Bool, +v: String, +want: String, acc: Bool) -> Bool:
  match is_conn:
    case True{}:
      Bool.or(acc, x_h1.opt_has(v, want))
    case False{}:
      acc

def x_h1.conn_has.go(hs: List<&2, HTTP.Hdr>, +want: String, acc: Bool) -> Bool:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.conn_has.go(t, want, x_h1.conn_has.hit(x_h1.eq_ci(n, "connection"), v, want, acc))

def x_h1.conn_has(+hs: List<&2, HTTP.Hdr>, +want: String) -> Bool:
  x_h1.conn_has.go(hs, want, False{})

def x_h1.conn_close(+hs: List<&2, HTTP.Hdr>) -> Bool:
  x_h1.conn_has(hs, "close")

def x_h1.head_is_11(head: Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>) -> Bool:
  match head:
    case (Fail{e}, p3):
      False{}
    case (Done{+rh}, p3):
      match rh:
        case HTTP.H1Head{head2, is_11}:
          is_11

def x_h1.keep_open(head: Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>, +hs: List<&2, HTTP.Hdr>) -> Bool:
  Bool.and(Bool.not(x_h1.conn_has(hs, "close")), Bool.or(x_h1.head_is_11(head), x_h1.conn_has(hs, "keep-alive")))

def x_h1.resp_keep(keep: Bool, +hs: List<&2, HTTP.Hdr>) -> Bool:
  Bool.and(keep, Bool.not(x_h1.conn_has(hs, "close")))

def x_h1.close_hdr(keep: Bool, +hs: List<&2, HTTP.Hdr>) -> List<&2, HTTP.Hdr>:
  match keep:
    case True{}:
      hs
    case False{}:
      HTTP.Hdr{"connection", "close"} <> hs

def x_h1.render_hs.skip(+n: String, +v: String, rev: List<&2, U32>, skip: Bool) -> List<&2, U32>:
  match skip:
    case True{}:
      rev
    case False{}:
      HTTP.x_rev_push(HTTP.x_str_bytes(n ++ ": " ++ v ++ "\r\n"), rev)

def x_h1.render_hs.close(is_conn: Bool, +v: String) -> Bool:
  match is_conn:
    case True{}:
      x_h1.opt_has(v, "close")
    case False{}:
      False{}

def x_h1.render_hs.keep.hit(is_conn: Bool, upgrade: Bool, +n: String, +v: String) -> Bool:
  match upgrade:
    case True{}:
      Bool.or(is_conn, x_h1.eq_ci(n, "upgrade"))
    case False{}:
      x_h1.render_hs.close(is_conn, v)

def x_h1.render_hs.keep(upgrade: Bool, +n: String, +v: String) -> Bool:
  x_h1.render_hs.keep.hit(x_h1.eq_ci(n, "connection"), upgrade, n, v)

def x_h1.render_hs.go(hs: List<&2, HTTP.Hdr>, rev: List<&2, U32>, +upgrade: Bool) -> List<&2, U32>:
  match hs:
    case Nil{}:
      rev
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.render_hs.go(t, x_h1.render_hs.skip(n, v, rev, Bool.and(x_h1.forbidden(n), Bool.not(x_h1.render_hs.keep(upgrade, n, v)))), upgrade)

def x_h1.render_cl.empty(upgrade: Bool) -> String:
  match upgrade:
    case True{}:
      ""
    case False{}:
      "Content-Length: 0\r\n"

def x_h1.render_cl(+body: List<&2, U32>, upgrade: Bool) -> String:
  match body:
    case Nil{}:
      x_h1.render_cl.empty(upgrade)
    case _ <> _:
      "Content-Length: " ++ U32.show(HTTP.x_len32(body)) ++ "\r\n"

def x_h1.render_req.go(+upgrade: Bool, bad: Bool, +method: String, +path: String, +host: String, +port: U32, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  Result<&1, &1, U32 & String, List<&2, U32>>:
  match bad:
    case True{}:
      Fail{(400, "bad request")}
    case False{}:
      Done{HTTP.x_cat.go(HTTP.x_rev_push(HTTP.x_str_bytes("\r\n"), x_h1.render_hs.go(hs, HTTP.x_rev_push(HTTP.x_str_bytes(method ++ " " ++ path ++ " HTTP/1.1\r\nHost: " ++ host ++ ":" ++ U32.show(port) ++ "\r\n" ++ x_h1.render_cl(body, upgrade)), Nil{}), upgrade)), body)}

def x_h1.render_req(+method: String, +path: String, +host: String, +port: U32, +hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  Result<&1, &1, U32 & String, List<&2, U32>>:
  x_h1.render_req.go(False{}, x_h1.bad_req(method, path, host, hs), method, path, host, port, hs, body)

def x_h1.reason(st: U32) -> String:
  match st:
    case 101:
      "Switching Protocols"
    case 200:
      "OK"
    case 204:
      "No Content"
    case 304:
      "Not Modified"
    case 400:
      "Bad Request"
    case 404:
      "Not Found"
    case 411:
      "Length Required"
    case 413:
      "Content Too Large"
    case 431:
      "Request Header Fields Too Large"
    case 500:
      "Internal Error"
    case 501:
      "Not Implemented"
    case 502:
      "Bad Gateway"
    case 505:
      "Version Not Supported"
    case _:
      SNil{}

def x_h1.show_resp(+status: U32, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) -> List<&2, U32>:
  HTTP.x_cat.go(HTTP.x_rev_push(HTTP.x_str_bytes("\r\n"), x_h1.render_hs.go(hs, HTTP.x_rev_push(HTTP.x_str_bytes("HTTP/1.1 " ++ U32.show(status) ++ " " ++ x_h1.reason(status) ++ "\r\nContent-Length: " ++ U32.show(HTTP.x_len32(body)) ++ "\r\n"), Nil{}), False{})), body)

def x_h1.show_resp_head(+status: U32, hs: List<&2, HTTP.Hdr>) -> List<&2, U32>:
  HTTP.x_cat(HTTP.x_rev_push(HTTP.x_str_bytes("\r\n"), x_h1.render_hs.go(hs, HTTP.x_rev_push(HTTP.x_str_bytes("HTTP/1.1 " ++ U32.show(status) ++ " " ++ x_h1.reason(status) ++ "\r\n"), Nil{}), True{})))

def x_h1.show_resp_head_len(+status: U32, hs: List<&2, HTTP.Hdr>, +clen: U32) -> List<&2, U32>:
  HTTP.x_cat(HTTP.x_rev_push(HTTP.x_str_bytes("\r\n"), x_h1.render_hs.go(hs, HTTP.x_rev_push(HTTP.x_str_bytes("HTTP/1.1 " ++ U32.show(status) ++ " " ++ x_h1.reason(status) ++ "\r\nContent-Length: " ++ U32.show(clen) ++ "\r\n"), Nil{}), False{})))

def x_h1.split.go(+bs: List<&2, U32>, found: Bool, +w: U32, acc: List<&2, U32>) -> List<&2, U32> & List<&2, U32> & Bool:
  match bs:
    case Nil{}:
      (List.reverse(&2, U32, acc), Nil{}, found)
    case +b <> t:
      match found:
        case True{}:
          (List.reverse(&2, U32, acc), b <> t, True{})
        case False{}:
          +w2 = (w * 256 + b : U32)
          x_h1.split.go(t, U32.is_eq(w2, 218762506), w2, b <> acc)

def x_h1.split(+bs: List<&2, U32>) -> List<&2, U32> & List<&2, U32> & Bool:
  x_h1.split.go(bs, False{}, 0, Nil{})

def x_h1.split_head(p: List<&2, U32> & List<&2, U32> & Bool) -> List<&2, U32>:
  match p:
    case (h, r, f):
      h

def x_h1.split_rest(p: List<&2, U32> & List<&2, U32> & Bool) -> List<&2, U32>:
  match p:
    case (h, r, f):
      r

def x_h1.split_found(p: List<&2, U32> & List<&2, U32> & Bool) -> Bool:
  match p:
    case (h, r, f):
      f

def x_h1.split.test.go(+bs: List<&2, U32>, found: Bool, +w: U32) -> Bool:
  match bs:
    case Nil{}:
      found
    case +b <> t:
      match found:
        case True{}:
          True{}
        case False{}:
          +w2 = (w * 256 + b : U32)
          x_h1.split.test.go(t, U32.is_eq(w2, 218762506), w2)

def x_h1.split.test(bs: List<&2, U32>) -> Bool:
  x_h1.split.test.go(bs, False{}, 0)

def x_h1.head_lines.cut(line_rev: String, rev: List<&2, String>) -> List<&2, String>:
  String.reverse(line_rev) <> rev

def x_h1.head_lines.turn(cut: Bool, +b: U32, line_rev: String, rev: List<&2, String>) -> String & List<&2, String>:
  match cut:
    case True{}:
      (SNil{}, x_h1.head_lines.cut(line_rev, rev))
    case False{}:
      (SCon{Chr{b}, line_rev}, rev)

def x_h1.head_lines.go(+bs: List<&2, U32>, carry: String & List<&2, String>) -> List<&2, String>:
  match bs:
    case Nil{}:
      match carry:
        case (line_rev, rev):
          List.reverse(&2, String, x_h1.head_lines.cut(line_rev, rev))
    case +b <> t:
      match carry:
        case (line_rev, rev):
          x_h1.head_lines.go(t, x_h1.head_lines.turn(U32.is_eq(b, 10), b, line_rev, rev))

def x_h1.head_lines(+head: List<&2, U32>) -> List<&2, String>:
  x_h1.head_lines.go(head, (SNil{}, Nil{}))

def x_h1.first_line(lines: List<&2, String>) -> String:
  match lines:
    case Nil{}:
      SNil{}
    case h <> t:
      h

def x_h1.rest_lines(lines: List<&2, String>) -> List<&2, String>:
  match lines:
    case Nil{}:
      Nil{}
    case h <> t:
      t

def x_h1.is_alpha_num(+code: U32) -> Bool:
  Bool.or(Bool.and(U32.is_ge(code, 48), U32.is_le(code, 57)),
    Bool.or(Bool.and(U32.is_ge(code, 65), U32.is_le(code, 90)),
      Bool.and(U32.is_ge(code, 97), U32.is_le(code, 122))))

def x_h1.is_tchar_sym.a(+code: U32) -> Bool:
  Bool.or(U32.is_eq(code, 33),
    Bool.or(U32.is_eq(code, 35),
      Bool.or(U32.is_eq(code, 36),
        Bool.or(U32.is_eq(code, 37),
          Bool.or(U32.is_eq(code, 38), U32.is_eq(code, 39))))))

def x_h1.is_tchar_sym.b(+code: U32) -> Bool:
  Bool.or(U32.is_eq(code, 42),
    Bool.or(U32.is_eq(code, 43),
      Bool.or(U32.is_eq(code, 45),
        Bool.or(U32.is_eq(code, 46),
          Bool.or(U32.is_eq(code, 94), U32.is_eq(code, 95))))))

def x_h1.is_tchar_sym.c(+code: U32) -> Bool:
  Bool.or(U32.is_eq(code, 96),
    Bool.or(U32.is_eq(code, 124), U32.is_eq(code, 126)))

def x_h1.is_tchar(+c: Char) -> Bool:
  +code = Char.to_u32(c)
  Bool.or(x_h1.is_alpha_num(code),
    Bool.or(x_h1.is_tchar_sym.a(code),
      Bool.or(x_h1.is_tchar_sym.b(code), x_h1.is_tchar_sym.c(code))))

def x_h1.method_ok.go(+s: String, acc: Bool) -> Bool:
  match s:
    case SNil{}:
      acc
    case SCon{+h, +t}:
      x_h1.method_ok.go(t, Bool.and(acc, x_h1.is_tchar(h)))

def x_h1.method_ok(+m: String) -> Bool:
  match m:
    case SNil{}:
      False{}
    case SCon{+h, +t}:
      x_h1.method_ok.go(SCon{h, t}, True{})

def x_h1.target_is_star(+p: String) -> Bool:
  String.eq(p, "*")

def x_h1.target_is_origin(+p: String) -> Bool:
  String.starts_with(p, "/")

def x_h1.target_is_absolute(+p: String) -> Bool:
  Bool.or(String.starts_with(p, "http://"),
    String.starts_with(p, "https://"))

def x_h1.target_is_authority(+p: String) -> Bool:
  Bool.and(Bool.not(String.contains(p, "/")),
    Bool.and(Bool.not(String.contains(p, " ")),
      Bool.and(Bool.not(String.is_empty(p)),
        Bool.not(String.eq(p, "*")))))

def x_h1.target_ok(+p: String) -> Bool:
  Bool.or(x_h1.target_is_star(p),
    Bool.or(x_h1.target_is_origin(p),
      Bool.or(x_h1.target_is_absolute(p),
        x_h1.target_is_authority(p))))

def x_h1.abs_path.idx.go(s: String, pos: U32, found: U32) -> U32:
  match s:
    case SNil{}:
      found
    case SCon{+h, +t}:
      +cut = Bool.or(Char.is_eq(h, '/'), Char.is_eq(h, '?'))
      +f0 = found
      +p2 = (pos + 1 : U32)
      +f2 = Bool.pick(U32, Bool.and(cut, U32.is_eq(f0, 0)), p2, f0)
      x_h1.abs_path.idx.go(t, p2, f2)

def x_h1.abs_path.at(+s: String, idx: U32) -> String:
  match idx:
    case 0:
      "/"
    case _:
      HTTP.x_str_drop32(s, (idx - 1 : U32))

def x_h1.abs_path(+s: String) -> String:
  x_h1.abs_path.at(s, x_h1.abs_path.idx.go(s, 0, 0))

def x_h1.target_norm.absolute(+p: String, is_http: Bool) -> String:
  match is_http:
    case True{}:
      x_h1.abs_path(HTTP.x_str_drop32(p, 7))
    case False{}:
      x_h1.abs_path(HTTP.x_str_drop32(p, 8))

def x_h1.target_norm.go(+p: String, is_abs: Bool) -> String:
  match is_abs:
    case True{}:
      x_h1.target_norm.absolute(p, String.starts_with(p, "http://"))
    case False{}:
      p

def x_h1.target_norm(+p: String) -> String:
  x_h1.target_norm.go(p, x_h1.target_is_absolute(p))

def x_h1.version_ok(+v: String) -> Bool:
  Bool.or(String.eq(v, "HTTP/1.0"), String.eq(v, "HTTP/1.1"))

def x_h1.is_http_version(+v: String) -> Bool:
  String.starts_with(v, "HTTP/")

def x_h1.req_valid(+m: String, +p: String, +v: String) -> Bool:
  Bool.and(x_h1.version_ok(String.trim(v)),
    Bool.and(x_h1.method_ok(m),
      Bool.and(x_h1.target_ok(p),
        Bool.and(Bool.not(x_h1.bad_char(m)),
          Bool.not(x_h1.bad_char(p))))))

def x_h1.req_tok(parts: List<&2, String>) -> Result<&1, &1, U32 & String, String & String & String & Bool>:
  match parts:
    case +m <> r1:
      match r1:
        case +p <> r2:
          match r2:
            case +v <> Nil{}:
              Done{(m, p, v, x_h1.req_valid(m, p, v))}
            case Nil{}:
              Fail{(400, "bad request line")}
            case +v <> r3:
              Fail{(400, "bad request line")}
        case Nil{}:
          Fail{(400, "bad request line")}
    case Nil{}:
      Fail{(400, "bad request line")}

def x_h1.req_head.bad_mp(+m: String, +p: String) -> Bool:
  Bool.or(Bool.not(x_h1.method_ok(m)),
    Bool.or(Bool.not(x_h1.target_ok(p)),
      Bool.or(x_h1.bad_char(m), x_h1.bad_char(p))))

def x_h1.req_head.ver_is_http(+v: String, is_http: Bool) -> Result<&1, &1, U32 & String, HTTP.H1Head>:
  match is_http:
    case True{}:
      Fail{(505, "version not supported")}
    case False{}:
      Fail{(400, "bad request")}

def x_h1.req_head.ver_bad(+m: String, +p: String, +v: String, bad: Bool) -> Result<&1, &1, U32 & String, HTTP.H1Head>:
  match bad:
    case True{}:
      Fail{(400, "bad request")}
    case False{}:
      x_h1.req_head.ver_is_http(v, x_h1.is_http_version(v))

def x_h1.req_head.ver(+m: String, +p: String, +v: String) -> Result<&1, &1, U32 & String, HTTP.H1Head>:
  x_h1.req_head.ver_bad(m, p, v, x_h1.req_head.bad_mp(m, p))

def x_h1.req_head(r: Result<&1, &1, U32 & String, String & String & String & Bool>) -> Result<&1, &1, U32 & String, HTTP.H1Head>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{q}:
      match q:
        case (m, p, v, ok):
          match ok:
            case True{}:
              Done{HTTP.H1Head{HTTP.ReqHead{m, x_h1.target_norm(p), Nil{}}, String.eq(String.trim(v), "HTTP/1.1")}}
            case False{}:
              x_h1.req_head.ver(m, p, String.trim(v))

def x_h1.req_join.hs(+m: String, +p: String, +is_11: Bool, hs: Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>) ->
  Result<&1, &1, U32 & String, HTTP.H1Head>:
  match hs:
    case Fail{e}:
      Fail{e}
    case Done{+headers}:
      Done{HTTP.H1Head{HTTP.ReqHead{m, p, headers}, is_11}}

def x_h1.req_join(tok: Result<&1, &1, U32 & String, HTTP.H1Head>, hs: Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>) ->
  Result<&1, &1, U32 & String, HTTP.H1Head>:
  match tok:
    case Fail{e}:
      Fail{e}
    case Done{+rh}:
      match rh:
        case HTTP.H1Head{head, is_11}:
          match head:
            case HTTP.ReqHead{+m, +p, +hs0}:
              x_h1.req_join.hs(m, p, is_11, hs)

def x_h1.res_valid(+v: String, +c: String) -> Bool:
  Bool.and(String.starts_with(v, "HTTP/1."),
    Bool.not(U32.is_eq(Maybe.default(&2, U32, U32.read(c), 0), 0)))

def x_h1.res_tok(parts: List<&2, String>) -> Result<&1, &1, U32 & String, U32 & Bool>:
  match parts:
    case v <> r1:
      match r1:
        case +c <> r2:
          Done{(Maybe.default(&2, U32, U32.read(c), 0), x_h1.res_valid(v, c))}
        case Nil{}:
          Fail{(400, "bad status")}
    case Nil{}:
      Fail{(400, "bad status")}

def x_h1.res_head(q: U32 & Bool) -> Result<&1, &1, U32 & String, U32>:
  match q:
    case (code, ok):
      match ok:
        case True{}:
          Done{code}
        case False{}:
          Fail{(400, "bad status")}

def x_h1.res_lift(r: Result<&1, &1, U32 & String, U32 & Bool>) -> Result<&1, &1, U32 & String, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{q}:
      x_h1.res_head(q)

def x_h1.is_blank(+l: String) -> Bool:
  Bool.or(String.is_empty(l), String.eq(l, "\r"))

def x_h1.field_scan.go(+s: String, +pos: U32, +found: Bool, hit: U32) -> Bool & U32:
  match s:
    case SNil{}:
      (found, hit)
    case SCon{+h, +t}:
      +is_col = Char.is_eq(h, ':')
      x_h1.field_scan.go(t, (pos + 1 : U32), Bool.or(found, is_col), Bool.pick(U32, Bool.and(is_col, Bool.not(found)), pos, hit))

def x_h1.field_scan(+s: String) -> Bool & U32:
  x_h1.field_scan.go(s, 0, False{}, 0)

def x_h1.parse_hs.named(+n: String, clean: Bool, +l1: String, +idx: U32, rev: List<&2, HTTP.Hdr>) -> U32 & List<&2, HTTP.Hdr>:
  match clean:
    case True{}:
      (0, HTTP.Hdr{n, String.trim(HTTP.x_str_drop32(l1, (idx + 1 : U32)))} <> rev)
    case False{}:
      (2, rev)

def x_h1.parse_hs.scanned(blank: Bool, +l1: String, rev: List<&2, HTTP.Hdr>, found_idx: Bool & U32) -> U32 & List<&2, HTTP.Hdr>:
  match blank:
    case True{}:
      (1, rev)
    case False{}:
      match found_idx:
        case (found, +idx):
          match found:
            case False{}:
              (2, rev)
            case True{}:
              +n = String.take(l1, U32.to_nat(idx))
              x_h1.parse_hs.named(n, String.eq(n, String.trim(n)), l1, idx, rev)

def x_h1.parse_hs.comb(ph: U32, +h: String, rev: List<&2, HTTP.Hdr>) -> U32 & List<&2, HTTP.Hdr>:
  match ph:
    case 0:
      +l1 = String.trim(h)
      x_h1.parse_hs.scanned(x_h1.is_blank(h), l1, rev, x_h1.field_scan(l1))
    case _:
      (ph, rev)

def x_h1.parse_hs.fin.pick(ph: U32, rev: List<&2, HTTP.Hdr>) ->
  Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>:
  match ph:
    case 0:
      Done{List.reverse(&2, HTTP.Hdr, rev)}
    case 1:
      Done{List.reverse(&2, HTTP.Hdr, rev)}
    case _:
      Fail{(400, "bad header")}

def x_h1.parse_hs.fin(acc: U32 & List<&2, HTTP.Hdr>) ->
  Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>:
  match acc:
    case (ph, rev):
      x_h1.parse_hs.fin.pick(ph, rev)

def x_h1.parse_hs.go(lines: List<&2, String>, acc: U32 & List<&2, HTTP.Hdr>) ->
  Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>:
  match lines:
    case Nil{}:
      x_h1.parse_hs.fin(acc)
    case +h <> t:
      match acc:
        case (ph, rev):
          x_h1.parse_hs.go(t, x_h1.parse_hs.comb(ph, h, rev))

def x_h1.parse_hs(lines: List<&2, String>) ->
  Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>:
  x_h1.parse_hs.go(lines, (0, Nil{}))

def x_h1.cl_at(is_cl: Bool, +v: String, +acc: U32) -> U32:
  match is_cl:
    case True{}:
      Maybe.default(&2, U32, U32.read(v), 0)
    case False{}:
      acc

def x_h1.cl_of.go(hs: List<&2, HTTP.Hdr>, +acc: U32) -> U32:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{n, v} <> t:
      x_h1.cl_of.go(t, x_h1.cl_at(x_h1.eq_ci(n, "content-length"), v, acc))

def x_h1.cl_of(hs: List<&2, HTTP.Hdr>) -> U32:
  x_h1.cl_of.go(hs, 0)

def x_h1.te_last.go(+xs: List<&2, String>, +acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      x_h1.te_last.go(t, h)

def x_h1.te_last(+xs: List<&2, String>) -> String:
  x_h1.te_last.go(xs, SNil{})

def x_h1.te_cod_ok(+v: String) -> Bool:
  +last = x_h1.te_last(String.split(String.to_lower(v), ','))
  +t = String.trim(last)
  Bool.or(String.eq(t, "chunked"), String.starts_with(t, "chunked;"))

def x_h1.te_at(is_te: Bool, +v: String, acc: Bool) -> Bool:
  match is_te:
    case True{}:
      Bool.and(acc, x_h1.te_cod_ok(v))
    case False{}:
      acc

def x_h1.te_go(hs: List<&2, HTTP.Hdr>, acc: Bool) -> Bool:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{n, v} <> t:
      x_h1.te_go(t, x_h1.te_at(x_h1.eq_ci(n, "transfer-encoding"), v, acc))

def x_h1.count_if(is_hit: Bool, +acc: U32) -> U32:
  match is_hit:
    case True{}:
      (acc + 1 : U32)
    case False{}:
      acc

def x_h1.hdr_count.go(+hs: List<&2, HTTP.Hdr>, +needle: String, +acc: U32) -> U32:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.hdr_count.go(t, needle, x_h1.count_if(x_h1.eq_ci(n, needle), acc))

def x_h1.cl_count(hs: List<&2, HTTP.Hdr>) -> U32:
  x_h1.hdr_count.go(hs, "content-length", 0)

def x_h1.cl_bad_at(is_cl: Bool, +v: String) -> Bool:
  match is_cl:
    case True{}:
      Bool.or(String.is_empty(v), Bool.not(HTTP.all_digits(v)))
    case False{}:
      False{}

def x_h1.cl_bad.go(+hs: List<&2, HTTP.Hdr>, acc: Bool) -> Bool:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.cl_bad.go(t, Bool.or(acc, x_h1.cl_bad_at(x_h1.eq_ci(n, "content-length"), v)))

def x_h1.cl_bad(hs: List<&2, HTTP.Hdr>) -> Bool:
  x_h1.cl_bad.go(hs, False{})

def x_h1.host_count(hs: List<&2, HTTP.Hdr>) -> U32:
  x_h1.hdr_count.go(hs, "host", 0)

def x_h1.host_empty_at(is_host: Bool, +v: String) -> Bool:
  match is_host:
    case True{}:
      String.is_empty(v)
    case False{}:
      False{}

def x_h1.host_empty.go(+hs: List<&2, HTTP.Hdr>, acc: Bool) -> Bool:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.host_empty.go(t, Bool.or(acc, x_h1.host_empty_at(x_h1.eq_ci(n, "host"), v)))

def x_h1.host_empty(hs: List<&2, HTTP.Hdr>) -> Bool:
  x_h1.host_empty.go(hs, False{})

def x_h1.te_any.go(+hs: List<&2, HTTP.Hdr>, acc: Bool) -> Bool:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.te_any.go(t, Bool.or(acc, x_h1.eq_ci(n, "transfer-encoding")))

def x_h1.te_any(hs: List<&2, HTTP.Hdr>) -> Bool:
  x_h1.te_any.go(hs, False{})

def x_h1.is_chunked(+hs: List<&2, HTTP.Hdr>) -> Bool:
  Bool.and(x_h1.te_any(hs), x_h1.te_go(hs, True{}))

def x_h1.fold_cl_bad_hit(is_cl: Bool, +v: String) -> Bool:
  match is_cl:
    case True{}:
      Bool.or(String.is_empty(v),
        Bool.or(Bool.not(HTTP.all_digits(v)),
          Maybe.is_none(&2, U32, U32.read(v))))
    case False{}:
      False{}

def x_h1.fold_te_ok_hit(is_te: Bool, +v: String, te_ok: Bool) -> Bool:
  match is_te:
    case True{}:
      Bool.and(te_ok, x_h1.te_cod_ok(v))
    case False{}:
      te_ok

def x_h1.fold_cl_val(+v: String, +old: U32, is_cl: Bool) -> U32:
  match is_cl:
    case True{}:
      Maybe.default(&2, U32, U32.read(v), 0)
    case False{}:
      old

def x_h1.head_fold.go(+hs: List<&2, HTTP.Hdr>, cl_bad: Bool, cl_n: U32, te_any: Bool, te_ok: Bool, host_n: U32, host_empty: Bool, cl_val: U32) -> Bool & U32 & Bool & Bool & U32 & Bool & U32:
  match hs:
    case Nil{}:
      (cl_bad, (cl_n, (te_any, (te_ok, (host_n, (host_empty, cl_val))))))
    case HTTP.Hdr{+n, +v} <> t:
      +is_cl = x_h1.name_is(n, "content-length")
      +is_te = x_h1.name_is(n, "transfer-encoding")
      +is_host = x_h1.name_is(n, "host")
      x_h1.head_fold.go(t,
        Bool.or(cl_bad, x_h1.fold_cl_bad_hit(is_cl, v)),
        x_h1.count_if(is_cl, cl_n),
        Bool.or(te_any, is_te),
        x_h1.fold_te_ok_hit(is_te, v, te_ok),
        x_h1.count_if(is_host, host_n),
        Bool.or(host_empty, Bool.and(is_host, String.is_empty(v))),
        x_h1.fold_cl_val(v, cl_val, is_cl))

def x_h1.head_fold(+hs: List<&2, HTTP.Hdr>) -> Bool & U32 & Bool & Bool & U32 & Bool & U32:
  x_h1.head_fold.go(hs, False{}, 0, False{}, True{}, 0, False{}, 0)

def server.head_err_go(cl_bad: Bool, cl_dup: Bool, te_bad: Bool, te_cl: Bool, h_dup: Bool, h_none: Bool, h_empty: Bool, is_11: Bool) -> U32:
  match cl_bad cl_dup te_bad te_cl h_dup h_none h_empty is_11:
    case True{} _ _ _ _ _ _ _:
      400
    case _ True{} _ _ _ _ _ _:
      400
    case _ _ True{} _ _ _ _ _:
      400
    case _ _ _ True{} _ _ _ _:
      400
    case _ _ _ _ True{} _ _ _:
      400
    case _ _ _ _ _ True{} _ True{}:
      400
    case _ _ _ _ _ _ True{} _:
      400
    case _ _ _ _ _ _ _ _:
      0

def x_h1.head_fold.use(f: Bool & U32 & Bool & Bool & U32 & Bool & U32, is_11: Bool) -> U32:
  match f:
    case (cb, r1):
      match r1:
        case (+cn, r2):
          match r2:
            case (+ta, r3):
              match r3:
                case (to, r4):
                  match r4:
                    case (+hn, r5):
                      match r5:
                        case (he, cv):
                          server.head_err_go(cb, U32.is_gt(cn, 1), Bool.and(ta, Bool.not(to)), Bool.and(ta, U32.is_gt(cn, 0)), U32.is_gt(hn, 1), U32.is_eq(hn, 0), he, is_11)

def x_h1.fold_cl(f: Bool & U32 & Bool & Bool & U32 & Bool & U32) -> U32:
  match f:
    case (_a, r1):
      match r1:
        case (_b, r2):
          match r2:
            case (_c, r3):
              match r3:
                case (_d, r4):
                  match r4:
                    case (_e, r5):
                      match r5:
                        case (_f, cv):
                          cv

def x_h1.fold_chunked(f: Bool & U32 & Bool & Bool & U32 & Bool & U32) -> Bool:
  match f:
    case (_a, r1):
      match r1:
        case (_b, r2):
          match r2:
            case (ta, r3):
              match r3:
                case (to, r4):
                  match r4:
                    case (_c, r5):
                      match r5:
                        case (_d, _e):
                          Bool.and(ta, to)

def server.head_err(+hs: List<&2, HTTP.Hdr>, is_11: Bool) -> U32:
  x_h1.head_fold.use(x_h1.head_fold(hs), is_11)

def server.is_status(+code: U32) -> Bool:
  Bool.and(U32.is_ge(code, 400), U32.is_lt(code, 600))

def x_h1.head_max() -> U32:
  16384

def x_h1.head_cap() -> U32:
  431

def x_h1.head_over(+n: U32) -> Bool:
  U32.is_gt(n, x_h1.head_max())

def x_h1.body_max() -> U32:
  134217728

def x_h1.body_fuel() -> Nat:
  8200n

def x_h1.fuel_cap(fuel: Nat, over: Bool) -> Nat:
  match over:
    case True{}:
      0n
    case False{}:
      fuel

def x_h1.head_phase(over: Bool) -> U32:
  match over:
    case True{}:
      0
    case False{}:
      2

def x_h1.cli_head_max() -> U32:
  65536

def x_h1.cli_head_over(+n: U32) -> Bool:
  U32.is_gt(n, x_h1.cli_head_max())

def x_h1.line_len.go(+s: String, +n: U32) -> U32:
  match s:
    case SNil{}:
      n
    case SCon{h, t}:
      x_h1.line_len.go(t, (n + 1 : U32))

def x_h1.line_len(+s: String) -> U32:
  x_h1.line_len.go(s, 0)

def x_h1.line_gate.go(hl: List<&2, String>, ok: Bool) -> Bool:
  match hl:
    case Nil{}:
      ok
    case +h <> t:
      x_h1.line_gate.go(t, Bool.and(ok, U32.is_le(x_h1.line_len(h), x_h1.head_max())))

def x_h1.line_gate.fin(ok: Bool, hl: List<&2, String>) -> Result<&1, &1, U32 & String, List<&2, String>>:
  match ok:
    case True{}:
      Done{hl}
    case False{}:
      Fail{(400, "line too long")}

def x_h1.line_gate(+hl: List<&2, String>) -> Result<&1, &1, U32 & String, List<&2, String>>:
  x_h1.line_gate.fin(x_h1.line_gate.go(hl, True{}), hl)

def x_h1.no_body.go(head: Bool, +status: U32) -> Bool:
  match head:
    case True{}:
      True{}
    case False{}:
      match status:
        case 204:
          True{}
        case 304:
          True{}
        case _:
          U32.is_lt(status, 200)

def x_h1.no_body(+method: String, +status: U32) -> Bool:
  x_h1.no_body.go(String.eq(method, "HEAD"), status)

def x_h1.frame_of.on(f: Bool & U32 & Bool & Bool & U32 & Bool & U32, +method: String, +status: U32) -> HTTP.BodyFrame:
  match f:
    case (_cb, r1):
      match r1:
        case (_cn, r2):
          match r2:
            case (ta, r3):
              match r3:
                case (to, r4):
                  match r4:
                    case (_hn, r5):
                      match r5:
                        case (_he, cv):
                          HTTP.BodyFrame{cv, Bool.and(ta, to), x_h1.no_body(method, status)}

def x_h1.frame_of(+hs: List<&2, HTTP.Hdr>, +method: String, +status: U32) -> HTTP.BodyFrame:
  x_h1.frame_of.on(x_h1.head_fold(hs), method, status)

def x_h1.hdr_cl.hit(is_cl: Bool, +v: String, acc: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match is_cl:
    case True{}:
      U32.read(v)
    case False{}:
      acc

def x_h1.hdr_cl.go(+hs: List<&2, HTTP.Hdr>, acc: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match hs:
    case Nil{}:
      acc
    case HTTP.Hdr{+n, +v} <> t:
      x_h1.hdr_cl.go(t, x_h1.hdr_cl.hit(x_h1.eq_ci(n, "content-length"), v, acc))

def x_h1.hdr_cl(+hs: List<&2, HTTP.Hdr>) -> Maybe<&2, U32>:
  x_h1.hdr_cl.go(hs, None{})

def x_h1.head_clen.go(m: Maybe<&2, U32>, +body: List<&2, U32>) -> U32:
  match m:
    case Some{n}:
      n
    case None{}:
      HTTP.x_len32(body)

def x_h1.head_clen(+hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) -> U32:
  x_h1.head_clen.go(x_h1.hdr_cl(hs), body)

def x_h1.chunk_init() -> HTTP.ChunkSt:
  HTTP.ChunkSt{0, 0n, 0, Nil{}}

def x_h1.chunk_st_of(+want: U32, +have: U32) -> U32:
  Bool.pick(U32, U32.is_eq(want, have), 3, 2)

def x_h1.chunk_rem_of(+want: U32, +have: U32) -> Nat:
  U32.to_nat((want - have : U32))

def x_h1.chunk_size.st(over: Bool) -> U32:
  match over:
    case True{}:
      9
    case False{}:
      7

def x_h1.hex_dig(+b: U32) -> U32:
  match b:
    case 48: 0
    case 49: 1
    case 50: 2
    case 51: 3
    case 52: 4
    case 53: 5
    case 54: 6
    case 55: 7
    case 56: 8
    case 57: 9
    case 65: 10
    case 66: 11
    case 67: 12
    case 68: 13
    case 69: 14
    case 70: 15
    case 97: 10
    case 98: 11
    case 99: 12
    case 100: 13
    case 101: 14
    case 102: 15
    case _: 99

def x_h1.size_step.go(bad: Bool, +size: U32, +d: U32) -> HTTP.ChunkSt:
  match bad:
    case True{}:
      HTTP.ChunkSt{15, 0n, 0, Nil{}}
    case False{}:
      HTTP.ChunkSt{x_h1.chunk_size.st(U32.is_gt(size, 268435455)), 0n, Bool.pick(U32, U32.is_gt(size, 268435455), 0, (size * 16 + d : U32)), Nil{}}

def x_h1.size_step(+size: U32, +d: U32) -> HTTP.ChunkSt:
  x_h1.size_step.go(U32.is_eq(d, 99), size, d)

type H1CliEv is Data:
  H1CliHead{head: HTTP.Head}
  H1CliData{buf: List<&2, U32>, len: U32, fin: Bool}

type H1CliOut is Data:
  H1CliContinue{}
  H1CliCancel{}

type H1Resp is Data:
  H1Resp{status: U32, headers: List<&2, HTTP.Hdr>, body: List<&2, HTTP.Bytes>}

# The buffered request as the accumulation lanes hand it over: the
# body rides as a rope of packed leaves, with no flatten pass. The
# old handler type (HTTP.Request with a flat body) keeps working
# through x_h1.req_http, which flattens once per request.
type H1Req is Data:
  H1Req{method: String, path: String, headers: List<&2, HTTP.Hdr>, body: List<&2, HTTP.Bytes>}

# Mode state of the packed stream lanes: `pw` says the pending list
# and the event buffers carry packed words (the *_packed entries);
# `pl` counts the pending bytes and `words`/`n` carry the last
# packed recv result from phase 9 to phase 10 of the client lane.
type H1Px is Data:
  H1Px{pw: Bool, pl: U32, words: List<&2, U32>, n: U32}

def x_h1.resp_status(r: H1Resp) -> U32:
  match r:
    case H1Resp{status, headers, body}:
      status


def x_h1.resp_headers(r: H1Resp) -> List<&2, HTTP.Hdr>:
  match r:
    case H1Resp{status, headers, body}:
      headers

def x_h1.resp_len(r: H1Resp) -> U32:
  match r:
    case H1Resp{status, headers, body}:
      HTTP.x_rope_len(body)


def x_h1.one_flat(+len: U32, whole: Bool, +packed: Bool, +buf: List<&2, U32>) -> List<&2, U32>:
  match whole:
    case True{}:
      match packed:
        case True{}:
          HTTP.x_unpack32(len, buf)
        case False{}:
          buf
    case False{}:
      match packed:
        case True{}:
          HTTP.x_unpack32(len, HTTP.x_unpack32.words(len, False{}, buf))
        case False{}:
          HTTP.x_take32(len, buf)

def x_h1.rope_flat.tail(t: List<&2, HTTP.Bytes>, p: HTTP.Bytes) -> List<&2, U32>:
  match t:
    case Nil{}:
      match p:
        case HTTP.Bytes{buf, len, whole, packed}:
          x_h1.one_flat(len, whole, packed, buf)
    case _ <> _:
      HTTP.x_rope_cat(p <> t)

def x_h1.rope_flat(+rope: List<&2, HTTP.Bytes>) -> List<&2, U32>:
  match rope:
    case Nil{}:
      Nil{}
    case p <> t:
      x_h1.rope_flat.tail(t, p)

def x_h1.resp_flat(r: H1Resp) -> List<&2, U32>:
  match r:
    case H1Resp{status, headers, body}:
      x_h1.rope_flat(body)

def x_h1.req_len(r: H1Req) -> U32:
  match r:
    case H1Req{method, path, headers, body}:
      HTTP.x_rope_len(body)

def x_h1.req_flat(r: H1Req) -> List<&2, U32>:
  match r:
    case H1Req{method, path, headers, body}:
      x_h1.rope_flat(body)

def x_h1.req_http(~B: HTTP.Request -> H1Resp, r: H1Req) -> H1Resp:
  match r:
    case H1Req{method, path, headers, body}:
      B(HTTP.Request{method, path, headers, x_h1.rope_flat(body)})

def x_h1.resp_raw(r: Result<&1, &1, U32 & String, H1Resp>) -> Result<&1, &1, U32 & String, List<&2, U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+resp}:
      Done{x_h1.resp_flat(resp)}

def x_h1.resp_text(r: Result<&1, &1, U32 & String, H1Resp>) -> Result<&1, &1, U32 & String, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+resp}:
      Done{HTTP.x_utf8_decode(x_h1.resp_flat(resp))}

def resp(status: U32, headers: List<&2, HTTP.Hdr>, +body: List<&2, U32>) -> H1Resp:
  H1Resp{status, headers, HTTP.x_rope_of(body <> Nil{})}

type H1Cut is Data:
  H1Got{buf: List<&2, U32>, len: U32, fin: Bool, rest: List<&2, U32>}
  H1Need{missing: U32, rest: List<&2, U32>}
  H1End{rest: List<&2, U32>}
  H1Bad{code: U32, msg: String}

def x_h1.chunk_payload.go(+bs: List<&2, U32>, left: U32, taken: U32, +size: U32, +acc: List<&2, List<&2, U32>>, +orig: List<&2, U32>) -> HTTP.ChunkSt & H1Cut:
  match bs:
    case Nil{}:
      (HTTP.ChunkSt{2, U32.to_nat(left), size, acc}, H1Got{orig, taken, True{}, Nil{}})
    case h <> t:
      match left:
        case 0:
          (HTTP.ChunkSt{3, 0n, size, acc}, H1Got{orig, taken, False{}, h <> t})
        case _:
          x_h1.chunk_payload.go(t, (left - 1 : U32), (taken + 1 : U32), size, acc, orig)

# One walk over the payload buffer replaces the length count plus
# the drop on the boundary piece: the walker stops at the chunk
# end, and the suffix it stops on is the rest, shared spine intact.
def x_h1.chunk_payload(+want: U32, +size: U32, +acc: List<&2, List<&2, U32>>, +bs: List<&2, U32>) -> HTTP.ChunkSt & H1Cut:
  match bs:
    case _:
      x_h1.chunk_payload.go(bs, want, 0, size, acc, bs)

def x_h1.cut_unit.go(g: H1Cut) -> HTTP.UnitOut:
  match g:
    case H1Got{buf, len, whole, rest}:
      match whole:
        case True{}:
          HTTP.Got{buf, False{}, rest}
        case False{}:
          HTTP.Got{HTTP.x_take32(len, buf), False{}, rest}
    case H1Need{missing, rest}:
      HTTP.NeedMore{missing, rest}
    case H1End{rest}:
      HTTP.End{rest}
    case H1Bad{code, msg}:
      HTTP.Bad{code, msg}

def x_h1.cut_unit(c: H1Cut) -> HTTP.UnitOut:
  x_h1.cut_unit.go(c)

def x_h1.chunk_unit(r: HTTP.ChunkSt & H1Cut) -> HTTP.ChunkSt & HTTP.UnitOut:
  match r:
    case (st, c):
      (st, x_h1.cut_unit(c))

@unsafe
def x_h1.chunk_step(st: HTTP.ChunkSt, +bs: List<&2, U32>) -> HTTP.ChunkSt & H1Cut:
  match st:
    case HTTP.ChunkSt{st2, rem, size, acc}:
      match st2:
        case 0:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case b <> rest:
              match b:
                case 48:
                  x_h1.chunk_step(HTTP.ChunkSt{0, 0n, 0, Nil{}}, rest)
                case 59:
                  x_h1.chunk_step(HTTP.ChunkSt{1, 0n, 0, Nil{}}, rest)
                case 13:
                  match rest:
                    case Nil{}:
                      (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, [13]})
                    case 10 <> rest2:
                      x_h1.chunk_step(HTTP.ChunkSt{5, 0n, 0, Nil{}}, rest2)
                    case _:
                      (st, H1Bad{400, "bad chunked"})
                case _:
                  x_h1.chunk_step(HTTP.ChunkSt{7, 0n, 0, Nil{}}, bs)
        case 7:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case b <> rest:
              match b:
                case 59:
                  x_h1.chunk_step(HTTP.ChunkSt{1, 0n, size, Nil{}}, rest)
                case 13:
                  match rest:
                    case Nil{}:
                      (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, [13]})
                    case 10 <> rest2:
                      x_h1.chunk_step(HTTP.ChunkSt{2, U32.to_nat(size), 0, Nil{}}, rest2)
                    case _:
                      (st, H1Bad{400, "bad chunked"})
                case _:
                  x_h1.chunk_step(x_h1.size_step(size, x_h1.hex_dig(b)), rest)
        case 1:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case b <> rest:
              match b:
                case 13:
                  match rest:
                    case Nil{}:
                      (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, [13]})
                    case 10 <> rest2:
                      x_h1.chunk_step(HTTP.ChunkSt{2, U32.to_nat(size), 0, Nil{}}, rest2)
                    case _:
                      (st, H1Bad{400, "bad chunked"})
                case _:
                  x_h1.chunk_step(HTTP.ChunkSt{1, 0n, size, acc}, rest)
        case 2:
          match rem:
            case 0n:
              x_h1.chunk_step(HTTP.ChunkSt{3, 0n, size, acc}, bs)
            case 1n+c:
              match bs:
                case Nil{}:
                  (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
                case _ <> _:
                  x_h1.chunk_payload(U32.from_nat(rem), size, acc, bs)
        case 3:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case 13 <> t:
              x_h1.chunk_step(HTTP.ChunkSt{4, 0n, size, acc}, t)
            case _:
              (st, H1Bad{400, "bad chunked"})
        case 4:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case 10 <> t:
              x_h1.chunk_step(HTTP.ChunkSt{0, 0n, size, acc}, t)
            case _:
              (st, H1Bad{400, "bad chunked"})
        case 9:
          (st, H1Bad{400, "chunk size"})
        case 5:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case 13 <> t:
              x_h1.chunk_step(HTTP.ChunkSt{6, 0n, size, acc}, t)
            case _:
              (st, H1Bad{400, "bad chunked"})
        case 6:
          match bs:
            case Nil{}:
              (HTTP.ChunkSt{st2, rem, size, acc}, H1Need{1, Nil{}})
            case 10 <> t:
              match t:
                case Nil{}:
                  (st, H1End{Nil{}})
                case _ <> t2:
                  (st, H1Bad{400, "bad chunked"})
            case _:
              (st, H1Bad{400, "bad chunked"})
        case 15:
          (st, H1Bad{400, "bad chunked"})
        case _:
          (st, H1Bad{400, "bad chunked"})

@unsafe
# The chunked codec stays in bytes (it parses hex and CRLF byte by
# byte); each piece it hands over is packed once into a leaf, so the
# accumulated body costs a quarter of the cells and the finish needs
# no length walk.
def client.chunk(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), phase: U32, r: HTTP.ChunkSt & HTTP.UnitOut, fuel: Nat, rev: List<&2, HTTP.Bytes>, buf: List<&2, U32>, +code: U32, hs: List<&2, HTTP.Hdr>, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match phase:
    case 0:
      match r:
        case (st2, out):
          match out:
            case HTTP.Got{+chunk, fin, +rest}:
              (sock, _r0) = got
              client.chunk(~recv, ~send, ~close, 0, x_h1.chunk_unit(x_h1.chunk_step(st2, rest)), fuel, HTTP.x_pack32(chunk) <> rev, rest, code, hs, (sock, Done{Nil{}}))
            case HTTP.NeedMore{missing, +rest}:
              match fuel:
                case 0n:
                  (sock2, _r1) = got
                  IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock2, Fail{(413, "response too long")}))
                case 1n+f:
                  (sock3, _r2) = got
                  do IO<Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>>:
                    r1 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(sock3, 16384)
                    client.chunk(~recv, ~send, ~close, 1, x_h1.chunk_unit(x_h1.chunk_step(st2, Nil{})), f, rev, rest, code, hs, r1)
            case HTTP.End{rest}:
              (sock4, _r3) = got
              IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock4, Done{(H1Resp{code, hs, rev}, rest)}))
            case HTTP.Bad{code2, msg}:
              (sock5, _r4) = got
              IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock5, Fail{(code2, msg)}))
    case 1:
      match r:
        case (st2, out):
          match got:
            case (sock, r1):
              match r1:
                case Fail{e}:
                  IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
                case Done{+part}:
                  match part:
                    case Nil{}:
                      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{(400, "eof")}))
                    case h <> t:
                      +buf2 = List.append(&2, U32, buf, part)
                      client.chunk(~recv, ~send, ~close, 0, x_h1.chunk_unit(x_h1.chunk_step(st2, buf2)), fuel, rev, buf2, code, hs, (sock, Done{Nil{}}))
    case _:
      (s9, r9) = got
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s9, Fail{(502, "bad phase")}))

def x_h1.cross32.word(+ws: List<&2, U32>, +k: U32) -> U32:
  match ws:
    case Nil{}:
      0
    case h <> t:
      match k:
        case 0:
          h
        case _:
          x_h1.cross32.word(t, (k - 1 : U32))

def x_h1.cross32.mask(r: U32, +w: U32) -> U32:
  match r:
    case 0:
      0
    case 1:
      U32.and(w, 4278190080)
    case 2:
      U32.and(w, 4294901760)
    case _:
      U32.and(w, 4294967040)

def x_h1.cross32.low(r: U32, +w: U32) -> List<&2, U32>:
  match r:
    case 0:
      [U32.and(U32.shrn(w, 24n), 255), U32.and(U32.shrn(w, 16n), 255), U32.and(U32.shrn(w, 8n), 255), U32.and(w, 255)]
    case 1:
      [U32.and(U32.shrn(w, 16n), 255), U32.and(U32.shrn(w, 8n), 255), U32.and(w, 255)]
    case 2:
      [U32.and(U32.shrn(w, 8n), 255), U32.and(w, 255)]
    case _:
      [U32.and(w, 255)]

def x_h1.cross32.splitw(pk: U32 & U32) -> (U32 & List<&2, U32>) & U32:
  match pk:
    case (+r, +bw):
      ((x_h1.cross32.mask(r, bw), x_h1.cross32.low(r, bw)), r)

def x_h1.cross32.go3(sp: (U32 & List<&2, U32>) & U32, +tailn: U32, +len: U32, +head: List<&2, U32>, +tailw: List<&2, U32>) -> HTTP.Bytes & List<&2, U32>:
  match sp:
    case ((masked, low), r):
      (HTTP.Bytes{List.append(&2, U32, head, masked <> Nil{}), len, True{}, True{}}, HTTP.x_take32(tailn, List.append(&2, U32, low, HTTP.x_unpack32((tailn + r - 4 : U32), HTTP.x_drop32(1, tailw)))))

def x_h1.cross32.go(r: U32, +len: U32, +tailn: U32, +head: List<&2, U32>, +tailw: List<&2, U32>, +bw: U32) -> HTTP.Bytes & List<&2, U32>:
  match r:
    case 0:
      (HTTP.Bytes{head, len, True{}, True{}}, HTTP.x_unpack32(tailn, tailw))
    case _:
      x_h1.cross32.go3(x_h1.cross32.splitw((r, bw)), tailn, len, head, tailw)

# Splits packed words at `need` bytes without unpacking the body
# part: whole words pass, the boundary word keeps its top bytes in
# the body leaf, and only the tail bytes unpack. Answers the body
# leaf and the tail bytes past the need.
def x_h1.cross32(+need: U32, +n: U32, +words: List<&2, U32>) -> HTTP.Bytes & List<&2, U32>:
  match need:
    case _:
      x_h1.cross32.go(U32.mod(need, 4), need, (n - need : U32), HTTP.x_take32(U32.div(need, 4), words), HTTP.x_drop32(U32.div(need, 4), words), x_h1.cross32.word(words, U32.div(need, 4)))

# Packs one received chunk into words natively: the words plus the
# exact byte count. The Bend walk over the same bytes cost more than
# the length walk it replaced, so the grouping runs in the C/JS twin.
def pack32(bs: List<&2, U32>) -> IO(List<&2, U32> & U32):
  import "./effs/pack32.c"
  import "./effs/pack32.js"

def x_h1.pack_leaf_pk(leaf: HTTP.Bytes) -> List<&2, U32> & U32:
  match leaf:
    case HTTP.Bytes{buf, len, whole, packed}:
      (buf, len)

def x_h1.pack_recv.got(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>):
  (s, r) = got
  match r:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>, (s, Fail{e}))
    case Done{+part}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>, (s, Done{x_h1.pack_leaf_pk(HTTP.x_pack32(part))}))

# The packed-recv adapter for a caller that owns a byte transport
# (the public .conn arms): receive bytes, then pack in Bend. The
# owning entries pass the native packed recv instead.
def x_h1.pack_recv(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), sock: Socket, max: U32) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>):
  do IO<Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>>:
    r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(sock, max)
    x_h1.pack_recv.got(r)

def client.bd.eof(got: Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  (s, r) = got
  IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s, Fail{(400, "eof")}))

# The Content-Length accumulator. Each received chunk is packed
# once into a leaf (four bytes per cell) and consed onto the reversed
# rope, newest first, which is the order x_rope_cat and
# x_h1.rope_flat already expect. The pack count is the chunk length,
# so no separate length walk runs over the chunk (the old lane paid
# x_len_upto per chunk). A chunk past the remaining need crosses:
# only its first `need` bytes join the body and the rest is the tail.
@unsafe
def client.bd(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), phase: U32, +got: Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>, fuel: Nat, +need: U32, +code: U32, +hs: List<&2, HTTP.Hdr>, +rev: List<&2, HTTP.Bytes>, +tail: List<&2, U32>, +pend: List<&2, U32>, +pk: List<&2, U32> & U32, +leaf: HTTP.Bytes, +over: Bool, +n: U32, +spl: HTTP.Bytes & List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match phase:
    case 0:
      (s0, r0) = got
      match fuel:
        case 0n:
          IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s0, Fail{(413, "response too long")}))
        case 1n+f:
          match need:
            case 0:
              IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s0, Done{(H1Resp{code, hs, rev}, tail)}))
            case _:
              do IO<Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>>:
                r : Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32> <- recvp(s0, 16384)
                client.bd(~recv, ~send, ~close, ~recvp, 1, r, f, need, code, hs, rev, tail, pend, pk, leaf, over, n, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 1:
      (s1, r1) = got
      match r1:
        case Fail{e}:
          IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s1, Fail{e}))
        case Done{+pk}:
          client.bd(~recv, ~send, ~close, ~recvp, 2, (s1, Done{(Nil{}, 0)}), fuel, need, code, hs, rev, tail, pend, pk, leaf, False{}, 0, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 2:
      match pk:
        case (+words, +n2):
          client.bd(~recv, ~send, ~close, ~recvp, 4, got, fuel, need, code, hs, rev, tail, pend, pk, HTTP.Bytes{words, n2, True{}, True{}}, U32.is_gt(n2, need), n2, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 4:
      match n:
        case 0:
          client.bd.eof(got)
        case _:
          client.bd(~recv, ~send, ~close, ~recvp, 3, got, fuel, need, code, hs, rev, tail, pend, pk, leaf, over, n, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 6:
      match pk:
        case (words, n):
          match n:
            case 0:
              client.bd(~recv, ~send, ~close, ~recvp, 0, got, fuel, need, code, hs, rev, tail, pend, pk, leaf, over, n, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
            case _:
              client.bd(~recv, ~send, ~close, ~recvp, 2, got, fuel, need, code, hs, rev, tail, pend, pk, leaf, over, n, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 3:
      match pk:
        case (words, nn):
          match over:
            case True{}:
              client.bd(~recv, ~send, ~close, ~recvp, 7, got, fuel, 0, code, hs, rev, tail, pend, pk, leaf, over, n, x_h1.cross32(need, nn, words))
            case False{}:
              client.bd(~recv, ~send, ~close, ~recvp, 0, got, fuel, (need - n : U32), code, hs, leaf <> rev, Nil{}, pend, pk, leaf, over, n, spl)
    case 7:
      match spl:
        case (leaf2, tail2):
          client.bd(~recv, ~send, ~close, ~recvp, 0, got, fuel, 0, code, hs, leaf2 <> rev, tail2, pend, pk, leaf, over, n, spl)
    case _:
      (s9, r9) = got
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s9, Fail{(502, "bad phase")}))

@unsafe
def client.body_gp(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, +rest: List<&2, U32>, fuel: Nat, +code: U32, +hs: List<&2, HTTP.Hdr>, upg: Bool, chunked: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match upg:
    case True{}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{(502, "upgrade without 101")}))
    case False{}:
      match chunked:
        case True{}:
          client.chunk(~recv, ~send, ~close, 0, x_h1.chunk_unit(x_h1.chunk_step(x_h1.chunk_init(), rest)), fuel, Nil{}, rest, code, hs, (sock, Done{Nil{}}))
        case False{}:
          +clc = x_h1.fold_cl(x_h1.head_fold(hs))
          do IO<Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>>:
            pk2 : List<&2, U32> & U32 <- pack32(rest)
            client.bd(~recv, ~send, ~close, ~recvp, 6, (sock, Done{(Nil{}, 0)}), fuel, clc, code, hs, Nil{}, Nil{}, rest, pk2, HTTP.Bytes{Nil{}, 0, True{}, True{}}, False{}, 0, (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))

def client.hd2p(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, +rest: List<&2, U32>, fuel: Nat, +code: U32, +hs: List<&2, HTTP.Hdr>, nbody: Bool, chunked: Bool, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match nbody:
    case True{}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Done{(H1Resp{code, hs, Nil{}}, rest)}))
    case False{}:
      client.body_gp(~recv, ~send, ~close, ~recvp, sock, rest, fuel, code, hs, upg, chunked)

def client.hdp(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, +rest: List<&2, U32>, fuel: Nat, +code: U32, hsres: Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>, nbody: Bool, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match hsres:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{+hs}:
      client.hd2p(~recv, ~send, ~close, ~recvp, sock, rest, fuel, code, hs, nbody, x_h1.fold_chunked(x_h1.head_fold(hs)), upg)

def client.codedp(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, +method: String, +rest: List<&2, U32>, fuel: Nat, coderes: Result<&1, &1, U32 & String, U32>, hsres: Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match coderes:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{+code}:
      client.hdp(~recv, ~send, ~close, ~recvp, sock, rest, fuel, code, hsres, x_h1.no_body(method, code), upg)

def client.parsedp.lines(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), s1: Socket, +rest: List<&2, U32>, fuel: Nat, +method: String, upg: Bool, g: Result<&1, &1, U32 & String, List<&2, String>>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match g:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s1, Fail{e}))
    case Done{+hl}:
      client.codedp(~recv, ~send, ~close, ~recvp, s1, method, rest, fuel, x_h1.res_lift(x_h1.res_tok(String.split(x_h1.first_line(hl), ' '))), x_h1.parse_hs(x_h1.rest_lines(hl)), upg)

def client.parsedp.got(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), p: List<&2, U32> & List<&2, U32> & Bool, s1: Socket, fuel: Nat, +method: String, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match p:
    case (head, rest, found):
      client.parsedp.lines(~recv, ~send, ~close, ~recvp, s1, rest, fuel, method, upg, x_h1.line_gate(x_h1.head_lines(head)))

def client.parsedp(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), s1: Socket, +acc2: List<&2, U32>, fuel: Nat, +method: String, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  client.parsedp.got(~recv, ~send, ~close, ~recvp, x_h1.split(acc2), s1, fuel, method, upg)

def client.code_of_got(r: Result<&1, &1, U32 & String, U32>) -> U32:
  match r:
    case Fail{e}:
      0
    case Done{+code}:
      code

def x_h1.status_of.got(g: Result<&1, &1, U32 & String, List<&2, String>>) -> U32:
  match g:
    case Fail{e}:
      0
    case Done{+hl}:
      client.code_of_got(x_h1.res_lift(x_h1.res_tok(String.split(x_h1.first_line(hl), ' '))))

def x_h1.status_of(+acc: List<&2, U32>) -> U32:
  x_h1.status_of.got(x_h1.line_gate(x_h1.head_lines(x_h1.split_head(x_h1.split(acc)))))

def x_h1.is_info(+code: U32) -> Bool:
  Bool.and(Bool.and(U32.is_lt(99, code), U32.is_lt(code, 200)), U32.is_ne(code, 101))

@unsafe
def client.headp(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, fuel: Nat, +method: String, found: Bool, info: Bool, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match phase:
    case 0:
      (s0, r0) = got
      match fuel:
        case 0n:
          IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s0, Fail{(413, "response too long")}))
        case 1n+f:
          do IO<Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s0, 16384)
            client.headp(~recv, ~send, ~close, ~recvp, 1, r, acc, f, method, False{}, False{}, upg)
    case 1:
      (s1, r1) = got
      match r1:
        case Fail{e}:
          IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s1, Fail{e}))
        case Done{+part}:
          match part:
            case Nil{}:
              IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s1, Fail{(400, "eof")}))
            case h <> t:
              +acc2 = HTTP.x_cat(HTTP.x_rev_push(part, HTTP.x_cat(acc)))
              +over = x_h1.cli_head_over(HTTP.x_len32(acc2))
              client.headp(~recv, ~send, ~close, ~recvp, x_h1.head_phase(over), (s1, Done{Nil{}}), acc2, x_h1.fuel_cap(fuel, over), method, x_h1.split.test(acc2), False{}, upg)
    case 2:
      (s2, r2) = got
      match found:
        case False{}:
          client.headp(~recv, ~send, ~close, ~recvp, 0, (s2, Done{Nil{}}), acc, fuel, method, False{}, False{}, upg)
        case True{}:
          client.headp(~recv, ~send, ~close, ~recvp, 4, (s2, Done{Nil{}}), acc, fuel, method, False{}, x_h1.info_gate(x_h1.is_info(x_h1.status_of(acc)), acc), upg)
    case 4:
      (s4, r4) = got
      match info:
        case True{}:
          +rest = x_h1.split_rest(x_h1.split(acc))
          client.headp(~recv, ~send, ~close, ~recvp, 2, (s4, Done{Nil{}}), rest, fuel, method, x_h1.split.test(rest), False{}, upg)
        case False{}:
          client.parsedp(~recv, ~send, ~close, ~recvp, s4, acc, fuel, method, upg)
    case _:
      (s9, r9) = got
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (s9, Fail{(502, "bad phase")}))

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.head(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, fuel: Nat, +method: String, found: Bool, info: Bool, upg: Bool) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  client.headp(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), phase, got, acc, fuel, method, found, info, upg)

def client.openp.sent(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sent: Socket & Result<&1, &1, U32 & String, Unit>, +method: String) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  (sock, r) = sent
  match r:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{u}:
      client.headp(~recv, ~send, ~close, ~recvp, 0, (sock, Done{Nil{}}), Nil{}, x_h1.body_fuel(), method, False{}, False{}, True{})

def client.openp.send(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, rendered: Result<&1, &1, U32 & String, List<&2, U32>>, +method: String) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match rendered:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{+bytes}:
      do IO<Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, bytes)
        client.openp.sent(~recv, ~send, ~close, ~recvp, sent, method)

def client.openp.fit(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, +host: String, +port: U32, +method: String, +path: String, +hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, fit: Bool, ok: Bool) ->
  IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match fit:
    case True{}:
      match ok:
        case True{}:
          client.openp.send(~recv, ~send, ~close, ~recvp, sock, x_h1.render_req.go(True{}, x_h1.bad_req(method, path, host, hs), method, path, host, port, hs, body), method)
        case False{}:
          IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>,
            (sock, Fail{(413, "req too large")}))
    case False{}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>,
        (sock, Fail{(400, "bad request")}))

def client.openp.exch(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  client.openp.fit(~recv, ~send, ~close, ~recvp, sock, host, port, method, path, hs, body, HTTP.client.on.valid.go(host, port, path), HTTP.client.on.body_ok(body))

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.open.exch(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), sock: Socket, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  client.openp.exch(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), sock, host, port, method, path, hs, body)

def frame.cl(+fr: HTTP.BodyFrame) -> U32:
  match fr:
    case HTTP.BodyFrame{+cl, chunked, no_body}:
      cl

def frame.chunked(+fr: HTTP.BodyFrame) -> Bool:
  match fr:
    case HTTP.BodyFrame{cl, +chunked, no_body}:
      chunked

def frame.nbody(+fr: HTTP.BodyFrame) -> Bool:
  match fr:
    case HTTP.BodyFrame{cl, chunked, +no_body}:
      no_body

def frame.cl_fin.go(+chunk: List<&2, U32>, +rest: List<&2, U32>, +got: U32, +cl: U32, +seen: U32, fin: Bool, empty: Bool) -> HTTP.UnitOut:
  match fin:
    case True{}:
      HTTP.Got{chunk, True{}, rest}
    case False{}:
      match empty:
        case True{}:
          HTTP.NeedMore{(cl - seen : U32), rest}
        case False{}:
          HTTP.Got{chunk, False{}, rest}

def frame.cl_fin(+chunk: List<&2, U32>, +rest: List<&2, U32>, +got: U32, +cl: U32, +seen: U32) -> HTTP.UnitOut:
  frame.cl_fin.go(chunk, rest, got, cl, seen, U32.is_eq((seen + got : U32), cl), U32.is_eq(got, 0))

def frame.cl_arm(short: Bool, +need: U32, +cl: U32, +seen: U32, +have: U32, +pending: List<&2, U32>) -> HTTP.UnitOut:
  match short:
    case True{}:
      frame.cl_fin(pending, Nil{}, have, cl, seen)
    case False{}:
      frame.cl_fin(HTTP.x_take32(need, pending), HTTP.x_drop32(need, pending), need, cl, seen)

def frame.cl_cut(+need: U32, +cl: U32, +seen: U32, +have: U32, pending: List<&2, U32>) -> HTTP.UnitOut:
  frame.cl_arm(U32.is_lt(have, need), need, cl, seen, have, pending)

def frame.cl_next(+pending: List<&2, U32>, +cl: U32, +seen: U32, ok: Bool) -> HTTP.UnitOut:
  match ok:
    case True{}:
      frame.cl_cut((cl - seen : U32), cl, seen, HTTP.x_len_upto((cl - seen : U32), pending), pending)
    case False{}:
      HTTP.Bad{400, "eof"}

def frame.bcl_fin.go(+buf: List<&2, U32>, +rest: List<&2, U32>, +got: U32, +cl: U32, +seen: U32, fin: Bool, empty: Bool) -> H1Cut:
  match fin:
    case True{}:
      H1Got{buf, got, True{}, rest}
    case False{}:
      match empty:
        case True{}:
          H1Need{(cl - seen : U32), rest}
        case False{}:
          H1Got{buf, got, False{}, rest}

def frame.bcl_fin(+buf: List<&2, U32>, +rest: List<&2, U32>, +got: U32, +cl: U32, +seen: U32) -> H1Cut:
  frame.bcl_fin.go(buf, rest, got, cl, seen, U32.is_eq((seen + got : U32), cl), U32.is_eq(got, 0))

def frame.bcl_arm(short: Bool, +need: U32, +cl: U32, +seen: U32, +have: U32, +pending: List<&2, U32>) -> H1Cut:
  match short:
    case True{}:
      frame.bcl_fin(pending, Nil{}, have, cl, seen)
    case False{}:
      frame.bcl_fin(pending, HTTP.x_drop32(need, pending), need, cl, seen)

def frame.bcl_next(+pending: List<&2, U32>, +cl: U32, +seen: U32, ok: Bool) -> H1Cut:
  match ok:
    case True{}:
      +need = (cl - seen : U32)
      +have = HTTP.x_len_upto(need, pending)
      frame.bcl_arm(U32.is_lt(have, need), need, cl, seen, have, pending)
    case False{}:
      H1Bad{400, "eof"}

def frame.bnext(+chunked: Bool, +cst: HTTP.ChunkSt, +pending: List<&2, U32>, +cl: U32, +seen: U32) -> HTTP.ChunkSt & H1Cut:
  match chunked:
    case True{}:
      x_h1.chunk_step(cst, pending)
    case False{}:
      (x_h1.chunk_init(), frame.bcl_next(pending, cl, seen, Bool.not(U32.is_gt(seen, cl))))

def frame.bclp_next(+pending: List<&2, U32>, +plen: U32, +cl: U32, +seen: U32, ok: Bool) -> H1Cut:
  match plen:
    case 0:
      H1Need{(cl - seen : U32), pending}
    case _:
      match ok:
        case True{}:
          +need = (cl - seen : U32)
          +have = Bool.pick(U32, U32.is_lt(plen, need), plen, need)
          H1Got{pending, have, U32.is_eq((seen + have : U32), cl), Nil{}}
        case False{}:
          H1Bad{400, "eof"}

def x_h1.px_init(packed: Bool) -> H1Px:
  match packed:
    case True{}:
      H1Px{True{}, 0, Nil{}, 0}
    case False{}:
      H1Px{False{}, 0, Nil{}, 0}

def x_h1.px_of(pw: Bool, +pl: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>) -> H1Px:
  (s, r) = got
  match r:
    case Fail{e}:
      H1Px{pw, pl, Nil{}, 0}
    case Done{pk}:
      match pk:
        case (words, n):
          H1Px{pw, pl, words, n}

def x_h1.px_of_leaf(leaf: HTTP.Bytes) -> H1Px:
  match leaf:
    case HTTP.Bytes{buf, +len, whole, packed}:
      H1Px{True{}, len, buf, len}

def x_h1.words_of(leaf: HTTP.Bytes) -> List<&2, U32>:
  match leaf:
    case HTTP.Bytes{buf, len, whole, packed}:
      buf

def frame.cut_st(r: HTTP.ChunkSt & H1Cut) -> HTTP.ChunkSt & HTTP.UnitOut:
  match r:
    case (st, c):
      (st, x_h1.cut_unit(c))

def frame.next(+chunked: Bool, +cst: HTTP.ChunkSt, +pending: List<&2, U32>, +cl: U32, +seen: U32) -> HTTP.ChunkSt & HTTP.UnitOut:
  match chunked:
    case True{}:
      frame.cut_st(x_h1.chunk_step(cst, pending))
    case False{}:
      (x_h1.chunk_init(), frame.cl_next(pending, cl, seen, Bool.not(U32.is_gt(seen, cl))))


def client.stream.head_go(nbody: Bool) -> U32:
  match nbody:
    case True{}:
      2
    case False{}:
      0

def client.stream.head_act(+out: H1CliOut, nbody: Bool) -> U32:
  match out:
    case H1CliContinue{}:
      client.stream.head_go(nbody)
    case H1CliCancel{}:
      3

def client.stream.data_act(+out: H1CliOut, +fin: Bool) -> U32:
  match out:
    case H1CliContinue{}:
      match fin:
        case True{}:
          2
        case False{}:
          0
    case H1CliCancel{}:
      3

def client.stream.close(~close: Socket -> IO(Unit), s: Socket, r: Result<&1, &1, U32 & String, U32 & U32>) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    x : Unit <- close(s)
    IO.pure(Result<&1, &1, U32 & String, U32 & U32>, r)

def client.stream.headers(hsres: Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>, +code: U32) -> Result<&1, &1, U32 & String, HTTP.Head>:
  match hsres:
    case Fail{e}:
      Fail{e}
    case Done{+hs}:
      Done{HTTP.Head{code, hs}}

def client.stream.built(coderes: Result<&1, &1, U32 & String, U32>, hsres: Result<&1, &1, U32 & String, List<&2, HTTP.Hdr>>) -> Result<&1, &1, U32 & String, HTTP.Head>:
  match coderes:
    case Fail{e}:
      Fail{e}
    case Done{+code}:
      client.stream.headers(hsres, code)

def client.stream.parsed.got(g: Result<&1, &1, U32 & String, List<&2, String>>) -> Result<&1, &1, U32 & String, HTTP.Head>:
  match g:
    case Fail{e}:
      Fail{e}
    case Done{+hl}:
      client.stream.built(x_h1.res_lift(x_h1.res_tok(String.split(x_h1.first_line(hl), ' '))), x_h1.parse_hs(x_h1.rest_lines(hl)))

def client.stream.parsed(+acc: List<&2, U32>) -> Result<&1, &1, U32 & String, HTTP.Head>:
  client.stream.parsed.got(x_h1.line_gate(x_h1.head_lines(x_h1.split_head(x_h1.split(acc)))))

def client.stream.no_head() -> Result<&1, &1, U32 & String, HTTP.Head>:
  Fail{(400, "bad status")}

def x_h1.info_clean.go(r: Result<&1, &1, U32 & String, HTTP.Head>) -> Bool:
  match r:
    case Fail{e}:
      False{}
    case Done{+hd}:
      match hd:
        case HTTP.Head{+code, +hs}:
          x_h1.is_info(code)

def x_h1.info_clean(+acc: List<&2, U32>) -> Bool:
  x_h1.info_clean.go(client.stream.parsed(acc))

def x_h1.info_gate(probe: Bool, +acc: List<&2, U32>) -> Bool:
  match probe:
    case True{}:
      x_h1.info_clean(acc)
    case False{}:
      False{}

def client.exchp.sent(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sent: Socket & Result<&1, &1, U32 & String, Unit>, +method: String, +seed: List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  (sock, r) = sent
  match r:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{u}:
      client.headp(~recv, ~send, ~close, ~recvp, 2, (sock, Done{Nil{}}), seed, x_h1.body_fuel(), method, x_h1.split.test(seed), False{}, False{})

def client.exchp(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), sock: Socket, rendered: Result<&1, &1, U32 & String, List<&2, U32>>, +method: String, +seed: List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  match rendered:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{+bytes}:
      do IO<Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, bytes)
        client.exchp.sent(~recv, ~send, ~close, ~recvp, sent, method, seed)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.exch(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), sock: Socket, rendered: Result<&1, &1, U32 & String, List<&2, U32>>, +method: String, +seed: List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>):
  client.exchp(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), sock, rendered, method, seed)

# ---- public API for H1Resp ----------------------------------------------

def client.err_out(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, e: U32 & String) -> Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>:
  (s, _r) = got
  (s, Fail{e})

def client.counts_out(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +total: U32, +chunks: U32, +rest: List<&2, U32>) -> Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>:
  (s, _r) = got
  (s, Done{((total, chunks), H1Resp{0, Nil{}, Nil{}}, rest)})

@unsafe
def client.stream.data_act2(+out: H1CliOut, +fin: Bool) -> U32:
  match out:
    case H1CliContinue{}:
      Bool.pick(U32, fin, 1, 0)
    case H1CliCancel{}:
      2

@unsafe
def loop.client(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1CliEv -> H1CliOut, phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, fuel: Nat, found: Bool, +method: String, +nbody: Bool, +chunked: Bool, +cl: U32, +pending: List<&2, U32>, +seen: U32, +cst: HTTP.ChunkSt, act: U32, out: HTTP.ChunkSt & H1Cut, +total: U32, +chunks: U32, hres: Result<&1, &1, U32 & String, HTTP.Head>, +px: H1Px) -> IO(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>):
  match phase:
    case 0:
      (s0, r0) = got
      match fuel:
        case 0n:
          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s0, Fail{(413, "response too long")}))
        case 1n+f:
          do IO<Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s0, 16384)
            loop.client(~recv, ~recvp, ~H, 1, r, acc, f, False{}, method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
    case 1:
      (s1, r1) = got
      match r1:
        case Fail{e}:
          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s1, Fail{e}))
        case Done{+part}:
          match part:
            case Nil{}:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s1, Fail{(400, "eof")}))
            case h <> t:
              +acc2 = HTTP.x_cat(HTTP.x_rev_push(part, HTTP.x_cat(acc)))
              +over = x_h1.cli_head_over(HTTP.x_len32(acc2))
              loop.client(~recv, ~recvp, ~H, x_h1.head_phase(over), (s1, Done{Nil{}}), acc2, x_h1.fuel_cap(fuel, over), x_h1.split.test(acc2), method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
    case 2:
      match found:
        case True{}:
          loop.client(~recv, ~recvp, ~H, 3, got, acc, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, client.stream.parsed(acc), px)
        case False{}:
          loop.client(~recv, ~recvp, ~H, 0, got, acc, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
    case 3:
      match hres:
        case Fail{e}:
          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, e))
        case Done{+hd}:
          match hd:
            case HTTP.Head{+code, +hs}:
              loop.client(~recv, ~recvp, ~H, 4, got, acc, fuel, x_h1.is_info(code), method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
    case 4:
      match found:
        case True{}:
          +rest = x_h1.split_rest(x_h1.split(acc))
          loop.client(~recv, ~recvp, ~H, 2, got, rest, fuel, x_h1.split.test(rest), method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
        case False{}:
          match hres:
            case Fail{e}:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, e))
            case Done{+hd}:
              match hd:
                case HTTP.Head{+code, +hs}:
                  match px:
                    case H1Px{True{}, pl, words, n}:
                      +fr = x_h1.frame_of(hs, method, code)
                      +nb = frame.nbody(fr)
                      +lf = HTTP.x_pack32(x_h1.split_rest(x_h1.split(acc)))
                      loop.client(~recv, ~recvp, ~H, 5, got, Nil{}, fuel, False{}, method, nb, frame.chunked(fr), frame.cl(fr), x_h1.words_of(lf), 0, x_h1.chunk_init(), client.stream.head_act(H(H1CliHead{hd}), nb), (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, x_h1.px_of_leaf(lf))
                    case H1Px{False{}, pl, words, n}:
                      +fr = x_h1.frame_of(hs, method, code)
                      +nb = frame.nbody(fr)
                      loop.client(~recv, ~recvp, ~H, 5, got, Nil{}, fuel, False{}, method, nb, frame.chunked(fr), frame.cl(fr), x_h1.split_rest(x_h1.split(acc)), 0, x_h1.chunk_init(), client.stream.head_act(H(H1CliHead{hd}), nb), (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
    case 5:
      match chunked:
        case True{}:
          match act:
            case 0:
              loop.client(~recv, ~recvp, ~H, 6, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, 4, frame.bnext(chunked, cst, pending, cl, seen), total, chunks, hres, px)
            case 3:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, (8, "cancelled")))
            case _:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.counts_out(got, total, chunks, pending))
        case False{}:
          match act:
            case 0:
              match px:
                case H1Px{True{}, +pl, words, n}:
                  loop.client(~recv, ~recvp, ~H, 6, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, 4, (x_h1.chunk_init(), frame.bclp_next(pending, pl, cl, seen, Bool.not(U32.is_gt(seen, cl)))), total, chunks, hres, px)
                case H1Px{False{}, +pl, words, n}:
                  loop.client(~recv, ~recvp, ~H, 6, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, 4, frame.bnext(chunked, cst, pending, cl, seen), total, chunks, hres, px)
            case 3:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, (8, "cancelled")))
            case _:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.counts_out(got, total, chunks, pending))
    case 6:
      match out:
        case (st2, o):
          match o:
            case H1Got{+buf, +len, +fin, +rest}:
              match px:
                case H1Px{+pw, +pl, words, n}:
                  +seen2 = (seen + len : U32)
                  +fin2 = Bool.pick(Bool, Bool.and(chunked, fin), False{}, fin)
                  +pl2 = Bool.pick(U32, pw, (pl - len : U32), pl)
                  loop.client(~recv, ~recvp, ~H, 7, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, rest, seen2, st2, client.stream.data_act(H(H1CliData{buf, len, fin2}), fin2), (x_h1.chunk_init(), H1End{Nil{}}), (total + len : U32), (chunks + 1 : U32), hres, H1Px{pw, pl2, words, n})
            case H1Need{missing, +rest}:
              loop.client(~recv, ~recvp, ~H, 9, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, rest, seen, st2, act, (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
            case H1End{+rest}:
              loop.client(~recv, ~recvp, ~H, 13, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, rest, seen, cst, act, (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
            case H1Bad{code, msg}:
              IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, (400, "bad chunked")))
    case 7:
      match act:
        case 0:
          loop.client(~recv, ~recvp, ~H, 5, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, 0, (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
        case 3:
          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, (8, "cancelled")))
        case _:
          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.counts_out(got, total, chunks, pending))
    case 9:
      (+s9, _r9) = got
      match chunked:
        case True{}:
          do IO<Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s9, 16384)
            loop.client(~recv, ~recvp, ~H, 10, r, acc, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
        case False{}:
          match px:
            case H1Px{True{}, +pl, words, n}:
              do IO<Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>>:
                r : Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32> <- recvp(s9, 16384)
                loop.client(~recv, ~recvp, ~H, 10, (s9, Done{Nil{}}), acc, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, x_h1.px_of(True{}, pl, r))
            case H1Px{False{}, pl, words, n}:
              do IO<Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>>:
                r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s9, 16384)
                loop.client(~recv, ~recvp, ~H, 10, r, acc, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, act, out, total, chunks, hres, px)
    case 10:
      (s10, r10) = got
      match r10:
        case Fail{e}:
          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s10, Fail{e}))
        case Done{+part}:
          match part:
            case Nil{}:
              match chunked:
                case True{}:
                  IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s10, Fail{(400, "eof")}))
                case False{}:
                  match px:
                    case H1Px{True{}, +pl, +words, +n}:
                      match n:
                        case 0:
                          IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s10, Fail{(400, "eof")}))
                        case _:
                          +pend2 = List.append(&2, U32, pending, words)
                          +pl2 = (pl + n : U32)
                          loop.client(~recv, ~recvp, ~H, 5, (s10, Done{Nil{}}), Nil{}, fuel, False{}, method, nbody, chunked, cl, pend2, seen, cst, 0, (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, H1Px{True{}, pl2, words, n})
                    case H1Px{False{}, pl, words, n}:
                      IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s10, Fail{(400, "eof")}))
            case h <> t:
              match chunked:
                case True{}:
                  +pend2 = List.append(&2, U32, pending, part)
                  loop.client(~recv, ~recvp, ~H, 5, (s10, Done{Nil{}}), Nil{}, fuel, False{}, method, nbody, chunked, cl, pend2, seen, cst, 0, (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
                case False{}:
                  match px:
                    case H1Px{False{}, pl, words, n}:
                      +pend2 = List.append(&2, U32, pending, part)
                      loop.client(~recv, ~recvp, ~H, 5, (s10, Done{Nil{}}), Nil{}, fuel, False{}, method, nbody, chunked, cl, pend2, seen, cst, 0, (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
                    case H1Px{True{}, pl, words, n}:
                      IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (s10, Fail{(400, "eof")}))
    case 13:
      loop.client(~recv, ~recvp, ~H, 7, got, Nil{}, fuel, False{}, method, nbody, chunked, cl, pending, seen, cst, client.stream.data_act(H(H1CliData{Nil{}, 0, True{}}), True{}), (x_h1.chunk_init(), H1End{Nil{}}), total, chunks, hres, px)
    case _:
      IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, client.err_out(got, (502, "bad phase")))

def client.stream.exch.sent(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1CliEv -> H1CliOut, sent: Socket & Result<&1, &1, U32 & String, Unit>, +method: String, +seed: List<&2, U32>, +px: H1Px) -> IO(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>):
  (sock, r) = sent
  match r:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{u}:
      loop.client(~recv, ~recvp, ~H, 2, (sock, Done{Nil{}}), seed, x_h1.body_fuel(), x_h1.split.test(seed), method, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), 4, (x_h1.chunk_init(), H1End{Nil{}}), 0, 0, client.stream.no_head(), px)

def client.stream.exch(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1CliEv -> H1CliOut, sock: Socket, rendered: Result<&1, &1, U32 & String, List<&2, U32>>, +method: String, +seed: List<&2, U32>, +px: H1Px) -> IO(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>):
  match rendered:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, (sock, Fail{e}))
    case Done{+bytes}:
      do IO<Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, bytes)
        client.stream.exch.sent(~recv, ~recvp, ~H, sent, method, seed, px)

def client.once.close(~close: Socket -> IO(Unit), s: Socket, r: Result<&1, &1, U32 & String, H1Resp>) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  do IO<Result<&1, &1, U32 & String, H1Resp>>:
    x : Unit <- close(s)
    IO.pure(Result<&1, &1, U32 & String, H1Resp>, r)

def client.on.close(~close: Socket -> IO(Unit), s: Socket, r: Result<&1, &1, U32 & String, List<&2, H1Resp>>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  do IO<Result<&1, &1, U32 & String, List<&2, H1Resp>>>:
    x : Unit <- close(s)
    IO.pure(Result<&1, &1, U32 & String, List<&2, H1Resp>>, r)

def client.stream.fin(~close: Socket -> IO(Unit), out: Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  (s, r) = out
  match r:
    case Fail{e}:
      client.stream.close(~close, s, Fail{e})
    case Done{ans}:
      match ans:
        case ((t, c), resp, rest):
          client.stream.close(~close, s, Done{(t, c)})

def client.once.fin(~close: Socket -> IO(Unit), out: Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  (s, r) = out
  match r:
    case Fail{e}:
      client.once.close(~close, s, Fail{e})
    case Done{pr}:
      (resp, rest) = pr
      client.once.close(~close, s, Done{resp})

def client.connect(+host: String, +port: U32) -> IO(Result<&1, &1, U32 & String, Socket>):
  TCP.dial(host, port)

def client.connect_secure(+host: String, +port: U32) -> IO(Result<&1, &1, U32 & String, Socket>):
  TLS.tls_connect_noalpn(host, port)

def client.connect_insecure(+host: String, +port: U32) -> IO(Result<&1, &1, U32 & String, Socket>):
  TLS.tls_connect_noalpn_insecure(host, port)

def client.open.rewrap(~close: Socket -> IO(Unit), out: Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>) ->
  IO(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>):
  (s, r) = out
  match r:
    case Fail{e}:
      do IO<Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>>:
        x : Unit <- close(s)
        IO.pure(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>, Fail{e})
    case Done{pr}:
      (resp, rest) = pr
      IO.pure(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>, Done{(s, resp, rest)})

def client.openp.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>):
  match conn:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>, Fail{e})
    case Done{sock}:
      do IO<Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>>:
        out : Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>> <- client.openp.exch(~recv, ~send, ~close, ~recvp, sock, host, port, method, path, hs, body)
        client.open.rewrap(~close, out)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.open.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>):
  client.openp.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), conn, host, port, method, path, hs, body)

def client.open(+host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>):
  do IO<Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect(host, port)
    client.openp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, conn, host, port, method, path, hs, body)

def client.open_secure(+host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>):
  do IO<Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_secure(host, port)
    client.openp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, conn, host, port, method, path, hs, body)

def client.open_insecure(+host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>):
  do IO<Result<&1, &1, U32 & String, Socket & H1Resp & List<&2, U32>>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_insecure(host, port)
    client.openp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, conn, host, port, method, path, hs, body)

def client.stream.oncep.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1CliEv -> H1CliOut, conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, +px: H1Px) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  match conn:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, U32 & U32>, Fail{e})
    case Done{sock}:
      do IO<Result<&1, &1, U32 & String, U32 & U32>>:
        out : Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>> <- client.stream.exch(~recv, ~send, ~recvp, ~H, sock, x_h1.render_req(method, path, host, port, HTTP.Hdr{"connection", "close"} <> hs, body), method, Nil{}, px)
        client.stream.fin(~close, out)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.stream.once.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~H: H1CliEv -> H1CliOut, conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  client.stream.oncep.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), ~H, conn, host, port, method, path, hs, body, H1Px{False{}, 0, Nil{}, 0})

def client.stream.once_plain(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, packed: Bool) ->
  IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect(host, port)
    client.stream.oncep.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~H, conn, host, port, method, path, hs, body, x_h1.px_init(packed))

def client.stream.once(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, packed: Bool) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect(host, port)
    client.stream.oncep.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~H, conn, host, port, method, path, hs, body, x_h1.px_init(packed))

def client.stream.once_secure(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, packed: Bool) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_secure(host, port)
    client.stream.oncep.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~H, conn, host, port, method, path, hs, body, x_h1.px_init(packed))

def client.stream.once_insecure(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, +method: String, +path: String, hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, packed: Bool) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_insecure(host, port)
    client.stream.oncep.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~H, conn, host, port, method, path, hs, body, x_h1.px_init(packed))

def client.oncep.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, req: HTTP.Request) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  match conn:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, H1Resp>, Fail{e})
    case Done{sock}:
      match req:
        case HTTP.Request{+method, +path, +hs, +body}:
          do IO<Result<&1, &1, U32 & String, H1Resp>>:
            out : Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>> <- client.exchp(~recv, ~send, ~close, ~recvp, sock, x_h1.render_req(method, path, host, port, HTTP.Hdr{"connection", "close"} <> hs, body), method, Nil{})
            client.once.fin(~close, out)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.once.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, req: HTTP.Request) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  client.oncep.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), conn, host, port, req)

def client.once(+host: String, +port: U32, req: HTTP.Request) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  do IO<Result<&1, &1, U32 & String, H1Resp>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect(host, port)
    client.oncep.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, conn, host, port, req)

def client.once_secure(+host: String, +port: U32, req: HTTP.Request) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  do IO<Result<&1, &1, U32 & String, H1Resp>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_secure(host, port)
    client.oncep.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, conn, host, port, req)

def client.once_insecure(+host: String, +port: U32, req: HTTP.Request) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  do IO<Result<&1, &1, U32 & String, H1Resp>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_insecure(host, port)
    client.oncep.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, conn, host, port, req)

def client.stream.onp.go(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1CliEv -> H1CliOut, rest: List<&2, HTTP.Request>, +host: String, +port: U32, +tot: U32, +chks: U32, got: Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>>, +px: H1Px) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  match rest:
    case Nil{}:
      (s, r) = got
      match r:
        case Fail{e}:
          client.stream.close(~close, s, Fail{e})
        case Done{ans}:
          match ans:
            case ((t, c), resp, left):
              client.stream.close(~close, s, Done{((tot + t : U32), (chks + c : U32))})
    case HTTP.Request{+method, +path, +hs, +body} <> t:
      (s2, r2) = got
      match r2:
        case Fail{e}:
          client.stream.close(~close, s2, Fail{e})
        case Done{ans}:
          match ans:
            case ((t2, c2), resp, left):
              do IO<Result<&1, &1, U32 & String, U32 & U32>>:
                out : Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>> <- client.stream.exch(~recv, ~send, ~recvp, ~H, s2, x_h1.render_req(method, path, host, port, hs, body), method, left, px)
                client.stream.onp.go(~recv, ~send, ~close, ~recvp, ~H, t, host, port, (tot + t2 : U32), (chks + c2 : U32), out, px)

def client.stream.onp.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1CliEv -> H1CliOut, conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, reqs: List<&2, HTTP.Request>, +px: H1Px) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  match conn:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, U32 & U32>, Fail{e})
    case Done{sock}:
      match reqs:
        case Nil{}:
          client.stream.close(~close, sock, Done{(0, 0)})
        case HTTP.Request{+method, +path, +hs, +body} <> t:
          do IO<Result<&1, &1, U32 & String, U32 & U32>>:
            out : Socket & Result<&1, &1, U32 & String, (U32 & U32) & H1Resp & List<&2, U32>> <- client.stream.exch(~recv, ~send, ~recvp, ~H, sock, x_h1.render_req(method, path, host, port, hs, body), method, Nil{}, px)
            client.stream.onp.go(~recv, ~send, ~close, ~recvp, ~H, t, host, port, 0, 0, out, px)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.stream.on.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~H: H1CliEv -> H1CliOut, conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, reqs: List<&2, HTTP.Request>) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  client.stream.onp.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), ~H, conn, host, port, reqs, H1Px{False{}, 0, Nil{}, 0})

def client.stream.on(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, reqs: List<&2, HTTP.Request>, packed: Bool) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect(host, port)
    client.stream.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~H, conn, host, port, reqs, x_h1.px_init(packed))

def client.stream.on_secure(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, reqs: List<&2, HTTP.Request>, packed: Bool) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_secure(host, port)
    client.stream.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~H, conn, host, port, reqs, x_h1.px_init(packed))

def client.stream.on_insecure(~H: H1CliEv -> H1CliOut, +host: String, +port: U32, reqs: List<&2, HTTP.Request>, packed: Bool) -> IO(Result<&1, &1, U32 & String, U32 & U32>):
  do IO<Result<&1, &1, U32 & String, U32 & U32>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_insecure(host, port)
    client.stream.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~H, conn, host, port, reqs, x_h1.px_init(packed))

def client.onp.go(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), rest: List<&2, HTTP.Request>, +host: String, +port: U32, acc: List<&2, H1Resp>, got: Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  match rest:
    case Nil{}:
      (s, r) = got
      match r:
        case Fail{e}:
          client.on.close(~close, s, Fail{e})
        case Done{pr}:
          (resp, left) = pr
          client.on.close(~close, s, Done{List.reverse(&2, H1Resp, resp <> acc)})
    case HTTP.Request{+method, +path, +hs, +body} <> t:
      (s2, r2) = got
      match r2:
        case Fail{e}:
          client.on.close(~close, s2, Fail{e})
        case Done{pr2}:
          (resp2, left2) = pr2
          do IO<Result<&1, &1, U32 & String, List<&2, H1Resp>>>:
            out : Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>> <- client.exchp(~recv, ~send, ~close, ~recvp, s2, x_h1.render_req(method, path, host, port, hs, body), method, left2)
            client.onp.go(~recv, ~send, ~close, ~recvp, t, host, port, resp2 <> acc, out)

def client.onp.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, reqs: List<&2, HTTP.Request>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  match conn:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, List<&2, H1Resp>>, Fail{e})
    case Done{sock}:
      match reqs:
        case Nil{}:
          client.on.close(~close, sock, Done{Nil{}})
        case HTTP.Request{+method, +path, +hs, +body} <> t:
          do IO<Result<&1, &1, U32 & String, List<&2, H1Resp>>>:
            out : Socket & Result<&1, &1, U32 & String, H1Resp & List<&2, U32>> <- client.exchp(~recv, ~send, ~close, ~recvp, sock, x_h1.render_req(method, path, host, port, hs, body), method, Nil{})
            client.onp.go(~recv, ~send, ~close, ~recvp, t, host, port, Nil{}, out)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def client.on.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), conn: Result<&1, &1, U32 & String, Socket>, +host: String, +port: U32, reqs: List<&2, HTTP.Request>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  client.onp.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), conn, host, port, reqs)

def client.on(+host: String, +port: U32, reqs: List<&2, HTTP.Request>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  do IO<Result<&1, &1, U32 & String, List<&2, H1Resp>>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect(host, port)
    client.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, conn, host, port, reqs)

def client.on_secure(+host: String, +port: U32, reqs: List<&2, HTTP.Request>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  do IO<Result<&1, &1, U32 & String, List<&2, H1Resp>>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_secure(host, port)
    client.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, conn, host, port, reqs)

def client.on_insecure(+host: String, +port: U32, reqs: List<&2, HTTP.Request>) -> IO(Result<&1, &1, U32 & String, List<&2, H1Resp>>):
  do IO<Result<&1, &1, U32 & String, List<&2, H1Resp>>>:
    conn : Result<&1, &1, U32 & String, Socket> <- client.connect_insecure(host, port)
    client.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, conn, host, port, reqs)

def client.exch_once(+host: String, +port: U32, req: HTTP.Request, +insecure: Bool) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  match insecure:
    case True{}:
      client.once_insecure(host, port, req)
    case False{}:
      client.once_secure(host, port, req)

def request.go(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: String, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, String>):
  do IO<Result<&1, &1, U32 & String, String>>:
    r : Result<&1, &1, U32 & String, H1Resp> <- client.exch_once(host, port, HTTP.Request{method, path, hs, HTTP.x_utf8_encode(body)}, insecure)
    IO.pure(Result<&1, &1, U32 & String, String>, x_h1.resp_text(r))

def request.fit(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: String, +insecure: Bool, fit: Bool) ->
  IO(Result<&1, &1, U32 & String, String>):
  match fit:
    case True{}:
      request.go(host, port, path, method, hs, body, insecure)
    case False{}:
      IO.pure(Result<&1, &1, U32 & String, String>, Fail{(400, "bad request")})

def request(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: String) ->
  IO(Result<&1, &1, U32 & String, String>):
  request.fit(host, port, path, method, hs, body, False{}, HTTP.client.on.valid.go(host, port, path))

def request_insecure(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: String) ->
  IO(Result<&1, &1, U32 & String, String>):
  request.fit(host, port, path, method, hs, body, True{}, HTTP.client.on.valid.go(host, port, path))

def request_bytes.go(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  do IO<Result<&1, &1, U32 & String, List<&2, U32>>>:
    r : Result<&1, &1, U32 & String, H1Resp> <- client.exch_once(host, port, HTTP.Request{method, path, hs, body}, insecure)
    IO.pure(Result<&1, &1, U32 & String, List<&2, U32>>, x_h1.resp_raw(r))

def request_bytes.fit(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>, +insecure: Bool, fit: Bool) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  match fit:
    case True{}:
      request_bytes.go(host, port, path, method, hs, body, insecure)
    case False{}:
      IO.pure(Result<&1, &1, U32 & String, List<&2, U32>>, Fail{(400, "bad request")})

def request_bytes(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  request_bytes.fit(host, port, path, method, hs, body, False{}, HTTP.client.on.valid.go(host, port, path))

def request_bytes_insecure(+host: String, +port: U32, +path: String, +method: String, +hs: List<&2, HTTP.Hdr>, +body: List<&2, U32>) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  request_bytes.fit(host, port, path, method, hs, body, True{}, HTTP.client.on.valid.go(host, port, path))

def fetch.url.go(secure: Bool, +host: String, port: U32, path: String, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, String>):
  match secure:
    case True{}:
      do IO<Result<&1, &1, U32 & String, String>>:
        r : Result<&1, &1, U32 & String, H1Resp> <- client.exch_once(host, port, HTTP.Request{"GET", path, Nil{}, Nil{}}, insecure)
        IO.pure(Result<&1, &1, U32 & String, String>, x_h1.resp_text(r))
    case False{}:
      do IO<Result<&1, &1, U32 & String, String>>:
        r : Result<&1, &1, U32 & String, H1Resp> <- client.once(host, port, HTTP.Request{"GET", path, Nil{}, Nil{}})
        IO.pure(Result<&1, &1, U32 & String, String>, x_h1.resp_text(r))

def fetch_bytes.url.go(secure: Bool, +host: String, port: U32, path: String, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  match secure:
    case True{}:
      do IO<Result<&1, &1, U32 & String, List<&2, U32>>>:
        r : Result<&1, &1, U32 & String, H1Resp> <- client.exch_once(host, port, HTTP.Request{"GET", path, Nil{}, Nil{}}, insecure)
        IO.pure(Result<&1, &1, U32 & String, List<&2, U32>>, x_h1.resp_raw(r))
    case False{}:
      do IO<Result<&1, &1, U32 & String, List<&2, U32>>>:
        r : Result<&1, &1, U32 & String, H1Resp> <- client.once(host, port, HTTP.Request{"GET", path, Nil{}, Nil{}})
        IO.pure(Result<&1, &1, U32 & String, List<&2, U32>>, x_h1.resp_raw(r))

def fetch.url(u: Bool & String & U32 & String, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, String>):
  (secure, host, port, path) = u
  fetch.url.go(secure, host, port, path, insecure)

def fetch_bytes.url(u: Bool & String & U32 & String, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  (secure, host, port, path) = u
  fetch_bytes.url.go(secure, host, port, path, insecure)

def fetch.r(parsed: Result<&1, &1, U32 & String, Bool & String & U32 & String>, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, String>):
  match parsed:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, String>, Fail{e})
    case Done{u}:
      fetch.url(u, insecure)

def fetch_bytes.r(parsed: Result<&1, &1, U32 & String, Bool & String & U32 & String>, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  match parsed:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, List<&2, U32>>, Fail{e})
    case Done{u}:
      fetch_bytes.url(u, insecure)

def fetch(+url: String) -> IO(Result<&1, &1, U32 & String, String>):
  fetch.r(HTTP.x_url.read(url), False{})

def fetch_insecure(+url: String) -> IO(Result<&1, &1, U32 & String, String>):
  fetch.r(HTTP.x_url.read(url), True{})

def fetch_bytes(+url: String) -> IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  fetch_bytes.r(HTTP.x_url.read(url), False{})

def fetch_bytes_insecure(+url: String) -> IO(Result<&1, &1, U32 & String, List<&2, U32>>):
  fetch_bytes.r(HTTP.x_url.read(url), True{})

def fetch_response.url.go(secure: Bool, +host: String, port: U32, path: String, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, H1Resp>):
  match secure:
    case True{}:
      client.exch_once(host, port, HTTP.Request{"GET", path, Nil{}, Nil{}}, insecure)
    case False{}:
      client.once(host, port, HTTP.Request{"GET", path, Nil{}, Nil{}})

def fetch_response.r(parsed: Result<&1, &1, U32 & String, Bool & String & U32 & String>, +insecure: Bool) ->
  IO(Result<&1, &1, U32 & String, H1Resp>):
  match parsed:
    case Fail{e}:
      IO.pure(Result<&1, &1, U32 & String, H1Resp>, Fail{e})
    case Done{u}:
      (secure, host, port, path) = u
      fetch_response.url.go(secure, host, port, path, insecure)

def fetch_response(+url: String) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  fetch_response.r(HTTP.x_url.read(url), False{})

def fetch_response_insecure(+url: String) -> IO(Result<&1, &1, U32 & String, H1Resp>):
  fetch_response.r(HTTP.x_url.read(url), True{})
  
type H1SrvEv is Data:
  H1ReqHead{head: HTTP.ReqHead}
  H1ReqData{buf: List<&2, U32>, len: U32, fin: Bool, rev: List<&2, U32>}
type H1SrvOut is Data:
  H1Continue{rev: List<&2, U32>}
  H1Respond{resp: H1Resp}
  H1Cancel{}

def server.stream.head_body(nbody: Bool, +rev: List<&2, U32>, +resp: H1Resp) -> U32 & List<&2, U32> & H1Resp:
  match nbody:
    case True{}:
      (2, rev, resp)
    case False{}:
      (0, rev, resp)

def server.stream.head_act(+out: H1SrvOut, nbody: Bool) -> U32 & List<&2, U32> & H1Resp:
  match out:
    case H1Continue{+rev}:
      server.stream.head_body(nbody, rev, H1Resp{0, Nil{}, Nil{}})
    case H1Respond{+resp}:
      (1, Nil{}, resp)
    case H1Cancel{}:
      (2, Nil{}, H1Resp{0, Nil{}, Nil{}})

def server.stream.data_act(+out: H1SrvOut, +fin: Bool) -> U32 & List<&2, U32> & H1Resp:
  match out:
    case H1Continue{+rev}:
      match fin:
        case True{}:
          (2, rev, H1Resp{0, Nil{}, Nil{}})
        case False{}:
          (0, rev, H1Resp{0, Nil{}, Nil{}})
    case H1Respond{+resp}:
      (1, Nil{}, resp)
    case H1Cancel{}:
      (2, Nil{}, H1Resp{0, Nil{}, Nil{}})

def server.stream.sent_close(~close: Socket -> IO(Unit), sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s, r) = sent
  close(s)

def server.safe_resp.go(+status: U32, +headers: List<&2, HTTP.Hdr>, +body: List<&2, U32>, bad: Bool) ->
  H1Resp:
  match bad:
    case True{}:
      H1Resp{500, Nil{}, Nil{}}
    case False{}:
      resp(status, headers, body)

def server.safe_resp(+resp: H1Resp) -> H1Resp:
  server.safe_resp.go(x_h1.resp_status(resp), x_h1.resp_headers(resp), x_h1.resp_flat(resp),
    x_h1.bad_hdrs(x_h1.resp_headers(resp)))

def server.stream.respond.go(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), s: Socket, +resp: H1Resp) -> IO(Unit):
  do IO<Unit>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(s, x_h1.show_resp(x_h1.resp_status(resp),
      x_h1.close_hdr(False{}, x_h1.resp_headers(resp)), x_h1.resp_flat(resp)))
    server.stream.sent_close(~close, sent)

def server.stream.respond(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +resp: H1Resp) -> IO(Unit):
  (s, r) = got
  server.stream.respond.go(~send, ~close, s, server.safe_resp(resp))

def server.stream.closed(~close: Socket -> IO(Unit), got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(Unit):
  (s, r) = got
  close(s)

def server.stream.bad(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> IO(Unit):
  server.stream.respond(~send, ~close, got, H1Resp{400, Nil{}, Nil{}})

def server.stream.told_go(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +code: U32, told: Bool) -> IO(Unit):
  match told:
    case True{}:
      server.stream.respond(~send, ~close, got, H1Resp{code, Nil{}, Nil{}})
    case False{}:
      server.stream.closed(~close, got)

def server.stream.told(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +code: U32) -> IO(Unit):
  server.stream.told_go(~send, ~close, got, code, server.is_status(code))

def server.stream.stop_told(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, e: U32 & String) -> IO(Unit):
  (code, msg) = e
  server.stream.told(~send, ~close, got, code)

def server.stream.head_ans(~H: H1SrvEv -> H1SrvOut, +code: U32, +m: String, +p: String, +hs: List<&2, HTTP.Hdr>, nb: Bool) -> U32 & List<&2, U32> & H1Resp:
  match code:
    case 0:
      server.stream.head_act(H(H1ReqHead{HTTP.ReqHead{m, p, hs}}), nb)
    case _:
      (code, Nil{}, H1Resp{0, Nil{}, Nil{}})

def server.stream.no_ans() -> U32 & List<&2, U32> & H1Resp:
  (0, Nil{}, H1Resp{0, Nil{}, Nil{}})

def server.stream.err_phase(+code: U32) -> U32:
  match code:
    case 0:
      5
    case _:
      4

def server.stream.no_head() -> Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>:
  (Fail{(400, "bad request")}, Nil{})

def server.stream.parsed.got(p: List<&2, U32> & List<&2, U32> & Bool) -> Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>:
  match p:
    case (head, rest, found):
      +hl = x_h1.head_lines(head)
      (x_h1.req_join(x_h1.req_head(x_h1.req_tok(String.split(x_h1.first_line(hl), ' '))), x_h1.parse_hs(x_h1.rest_lines(hl))), rest)

def server.stream.parsed(+acc: List<&2, U32>) -> Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>:
  server.stream.parsed.got(x_h1.split(acc))

def server.sock_of(got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>) -> Socket:
  (s, r) = got
  s

def server.told_sent(~close: Socket -> IO(Unit), sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Unit):
  (s2, r2) = sent
  close(s2)

def server.told_go(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), s: Socket, +code: U32, told: Bool) -> IO(Unit):
  match told:
    case True{}:
      do IO<Unit>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(s, x_h1.show_resp(code, [HTTP.Hdr{"connection", "close"}], Nil{}))
        server.told_sent(~close, sent)
    case False{}:
      close(s)

def server.told(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), s: Socket, e: U32 & String) -> IO(Unit):
  (+code, msg) = e
  server.told_go(~send, ~close, s, code, server.is_status(code))

def server.sent_keep(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), sent: Socket & Result<&1, &1, U32 & String, Unit>, keep: Bool, +rest: List<&2, U32>) ->
  IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  (s2, r2) = sent
  match r2:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>,
        (s2, Fail{e}))
    case Done{u}:
      match keep:
        case True{}:
          IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>,
            (s2, Done{rest}))
        case False{}:
          IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>,
            (s2, Fail{(0, "close")}))

def server.respond.head.result(r2: Result<&1, &1, U32 & String, Unit>, s2: Socket) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  match r2:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>, (s2, Fail{e}))
    case Done{u}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>, (s2, Fail{(0, "close")}))

def server.respond.head.sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  (s2, r2) = sent
  server.respond.head.result(r2, s2)

def x_h1.rst_wait() -> U32:
  50

def server.respond.later.sent(sent: Socket & Result<&1, &1, U32 & String, Unit>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  (s2, r2) = sent
  match r2:
    case Fail{e}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>, (s2, Fail{e}))
    case Done{u}:
      IO.pure(Socket & Result<&1, &1, U32 & String, List<&2, U32>>, (s2, Fail{(0, "close")}))

def server.respond.later(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), sock: Socket, +status: U32, +headers: List<&2, HTTP.Hdr>, +body: List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  do IO<Socket & Result<&1, &1, U32 & String, List<&2, U32>>>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, x_h1.show_resp(status, x_h1.close_hdr(False{}, headers), body))
    w : Unit <- IO.sleep(x_h1.rst_wait())
    server.respond.later.sent(sent)

def server.respond.head(~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), sock: Socket, +headers: List<&2, HTTP.Hdr>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  do IO<Socket & Result<&1, &1, U32 & String, List<&2, U32>>>:
    sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, x_h1.show_resp_head(101, headers))
    server.respond.head.sent(sent)

def server.respond.normal(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), is_head: Bool, sock: Socket, +status: U32, +headers: List<&2, HTTP.Hdr>, +body: List<&2, U32>, +keep: Bool, +rest: List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  match is_head:
    case True{}:
      +fk : Bool = x_h1.resp_keep(keep, headers)
      do IO<Socket & Result<&1, &1, U32 & String, List<&2, U32>>>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, x_h1.show_resp_head_len(status, x_h1.close_hdr(fk, headers), x_h1.head_clen(headers, body)))
        server.sent_keep(~recv, ~send, ~close, sent, fk, rest)
    case False{}:
      +fk : Bool = x_h1.resp_keep(keep, headers)
      do IO<Socket & Result<&1, &1, U32 & String, List<&2, U32>>>:
        sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(sock, x_h1.show_resp(status, x_h1.close_hdr(fk, headers), body))
        server.sent_keep(~recv, ~send, ~close, sent, fk, rest)

def server.respond(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), sock: Socket, +method: String, +resp: H1Resp, +keep: Bool, +rest: List<&2, U32>) -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  match resp:
    case H1Resp{+status, +headers, body}:
      match status:
        case 101:
          server.respond.head(~send, sock, headers)
        case 413:
          server.respond.later(~send, sock, status, headers, x_h1.rope_flat(body))
        case _:
          server.respond.normal(~recv, ~send, ~close, String.eq(method, "HEAD"), sock, status, headers, x_h1.rope_flat(body), keep, rest)

def server.answer(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~H: H1Req -> H1Resp, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +req: H1Req, keep: Bool, +rest: List<&2, U32>) ->
  IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  (s, r) = got
  match req:
    case H1Req{+method, +path, +headers, +body}:
      server.respond(~recv, ~send, ~close, s, method, server.safe_resp(H(req)), keep, rest)

def server.collect.head_go(nbody: Bool, chunked: Bool, +cl: U32) -> U32:
  match nbody:
    case True{}:
      1
    case False{}:
      match chunked:
        case True{}:
          0
        case False{}:
          Bool.pick(U32, U32.is_gt(cl, x_h1.body_max()), 2, 0)

def server.collect.got_route(over: Bool, chunked: Bool, fin: Bool) -> U32:
  match over:
    case True{}:
      2
    case False{}:
      match chunked:
        case True{}:
          0
        case False{}:
          match fin:
            case True{}:
              1
            case False{}:
              0

def x_h1.pk_of(got: Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>) -> List<&2, U32> & U32:
  (s, r) = got
  match r:
    case Fail{e}:
      (Nil{}, 0)
    case Done{pk}:
      pk

# The leaf and tail for one packed chunk at the Content-Length edge:
# inside the need the words ride as-is; past it only the first `rem`
# bytes join the body and the rest is the leftover for the next read.
def x_h1.cross_leaf(over: Bool, +rem: U32, +words: List<&2, U32>, +n: U32) -> HTTP.Bytes & List<&2, U32>:
  match over:
    case True{}:
      x_h1.cross32(rem, n, words)
    case False{}:
      (HTTP.Bytes{words, n, True{}, True{}}, Nil{})

def server.collect.answer(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~B: H1Req -> H1Resp, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +m: String, +p: String, +hs: List<&2, HTTP.Hdr>, head: Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>, rev: List<&2, HTTP.Bytes>, +rest: List<&2, U32>, +chunked: Bool) ->
  IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>):
  server.answer(~recv, ~send, ~close, ~B, got, H1Req{m, p, hs, rev}, x_h1.keep_open(head, hs), rest)

@unsafe
def loop.collect(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~B: H1Req -> H1Resp, phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, fuel: Nat, found: Bool, +nbody: Bool, +chunked: Bool, +cl: U32, +pending: List<&2, U32>, +seen: U32, +cst: HTTP.ChunkSt, ans: U32 & List<&2, U32> & H1Resp, out: HTTP.ChunkSt & HTTP.UnitOut, +head: Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>, +rev: List<&2, HTTP.Bytes>, +m: String, +p: String, +hs: List<&2, HTTP.Hdr>, +pk: List<&2, U32> & U32, +lf: HTTP.Bytes & List<&2, U32>) -> IO(Unit):
  match phase:
    case 0:
      (s0, r0) = got
      match fuel:
        case 0n:
          server.stream.told(~send, ~close, got, x_h1.head_cap())
        case 1n+f:
          do IO<Unit>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s0, 16384)
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 1, r, acc, f, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 1:
      (s1, r1) = got
      match r1:
        case Fail{e}:
          close(s1)
        case Done{+part}:
          match part:
            case Nil{}:
              close(s1)
            case h <> t:
              +acc2 = List.append(&2, U32, acc, part)
              +over = x_h1.head_over(HTTP.x_len32(acc2))
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, x_h1.head_phase(over), (s1, Done{Nil{}}), acc2, x_h1.fuel_cap(fuel, over), x_h1.split.test(acc2), nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 2:
      match found:
        case True{}:
          loop.collect(~recv, ~send, ~close, ~recvp, ~B, 3, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, server.stream.parsed(acc), rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case False{}:
          loop.collect(~recv, ~send, ~close, ~recvp, ~B, 0, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 3:
      match head:
        case (h3, p3):
          match h3:
            case Fail{e}:
              server.stream.stop_told(~send, ~close, got, e)
            case Done{+rh}:
              match rh:
                case HTTP.H1Head{head2, is_11}:
                  match head2:
                    case HTTP.ReqHead{+m, +p, +hs}:
                      +fr = x_h1.head_fold(hs)
                      +code = x_h1.head_fold.use(fr, is_11)
                      +ch2 = x_h1.fold_chunked(fr)
                      +cl2 = x_h1.fold_cl(fr)
                      +nb = Bool.and(Bool.or(String.eq(m, "GET"), String.eq(m, "HEAD")),
                        Bool.and(Bool.not(ch2), U32.is_eq(cl2, 0)))
                      loop.collect(~recv, ~send, ~close, ~recvp, ~B, server.stream.err_phase(code), got, Nil{}, fuel, False{}, nb, ch2, cl2, p3, 0, x_h1.chunk_init(), (Bool.pick(U32, U32.is_eq(code, 0), server.collect.head_go(nb, ch2, cl2), code), Nil{}, H1Resp{0, Nil{}, Nil{}}), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 4:
      match ans:
        case (a4, rev4, resp4):
          server.stream.told(~send, ~close, got, a4)
    case 5:
      match ans:
        case (0, rev5, resp5):
          loop.collect(~recv, ~send, ~close, ~recvp, ~B, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.next(chunked, cst, pending, cl, seen), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case (1, rev5, resp5):
          do IO<Unit>:
            out5 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.collect.answer(~recv, ~send, ~close, ~B, got, m, p, hs, head, rev, pending, chunked)
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 8, out5, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case (a5, rev5, resp5):
          do IO<Unit>:
            out5b : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), "", H1Resp{413, Nil{}, Nil{}}, False{}, Nil{})
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 8, out5b, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 6:
      match out:
        case (st2, o):
          match o:
            case HTTP.Got{+chunk, +fin, +rest}:
              +seen2 = (seen + HTTP.x_len32(chunk) : U32)
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 11, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen2, st2, (server.collect.got_route(U32.is_gt(seen2, x_h1.body_max()), chunked, fin), Nil{}, H1Resp{0, Nil{}, Nil{}}), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, HTTP.x_pack32(chunk) <> rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
            case HTTP.NeedMore{missing, +rest}:
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 12, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, st2, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
            case HTTP.End{+rest}:
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 13, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
            case HTTP.Bad{code, msg}:
              server.stream.bad(~send, ~close, got)
    case 8:
      (s8, r8) = got
      match r8:
        case Fail{e}:
          server.told(~send, ~close, s8, e)
        case Done{+seed}:
          match seed:
            case Nil{}:
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 0, (s8, Done{Nil{}}), Nil{}, x_h1.body_fuel(), False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
            case h <> t:
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 1, (s8, Done{seed}), Nil{}, x_h1.body_fuel(), False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 9:
      (+s9, +r9) = got
      match chunked:
        case True{}:
          do IO<Unit>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s9, 16384)
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 10, r, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case False{}:
          do IO<Unit>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32> <- recvp(s9, 16384)
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 16, (s9, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs, x_h1.pk_of(r), lf)
    case 10:
      (s10, r10) = got
      match r10:
        case Fail{e}:
          close(s10)
        case Done{+part}:
          match part:
            case Nil{}:
              server.told(~send, ~close, server.sock_of(got), (400, "eof"))
            case h <> t:
              +pend2 = List.append(&2, U32, pending, part)
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 6, (s10, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pend2, seen, cst, server.stream.no_ans(), frame.next(chunked, cst, pend2, cl, seen), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 11:
      match ans:
        case (2, rev11, resp11):
          do IO<Unit>:
            out11 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), "", H1Resp{413, Nil{}, Nil{}}, False{}, Nil{})
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 8, out11, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case (1, rev11, resp11):
          do IO<Unit>:
            out11b : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.collect.answer(~recv, ~send, ~close, ~B, got, m, p, hs, head, rev, pending, chunked)
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 8, out11b, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case (a11, rev11, resp11):
          loop.collect(~recv, ~send, ~close, ~recvp, ~B, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.next(chunked, cst, pending, cl, seen), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 12:
      match fuel:
        case 0n:
          do IO<Unit>:
            out12 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), "", H1Resp{413, Nil{}, Nil{}}, False{}, Nil{})
            loop.collect(~recv, ~send, ~close, ~recvp, ~B, 8, out12, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
        case 1n+f:
          loop.collect(~recv, ~send, ~close, ~recvp, ~B, 9, got, acc, f, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 13:
      do IO<Unit>:
        out13 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.collect.answer(~recv, ~send, ~close, ~B, got, m, p, hs, head, rev, pending, chunked)
        loop.collect(~recv, ~send, ~close, ~recvp, ~B, 8, out13, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, m, p, hs, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))
    case 16:
      match pk:
        case (words, +n):
          match n:
            case 0:
              server.told(~send, ~close, server.sock_of(got), (400, "eof"))
            case _:
              +seen2 = (seen + n : U32)
              +rem = (cl - seen : U32)
              loop.collect(~recv, ~send, ~close, ~recvp, ~B, 17, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen2, cst, (server.collect.got_route(U32.is_gt(seen2, x_h1.body_max()), False{}, Bool.or(U32.is_eq(seen2, cl), U32.is_gt(seen2, cl))), Nil{}, H1Resp{0, Nil{}, Nil{}}), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs, pk, x_h1.cross_leaf(U32.is_gt(n, rem), rem, words, n))
    case 17:
      match lf:
        case (leaf, rest):
          loop.collect(~recv, ~send, ~close, ~recvp, ~B, 11, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, cst, ans, out, head, leaf <> rev, m, p, hs, pk, lf)
    case _:
      server.stream.closed(~close, got)

@unsafe
def loop.server(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1SrvEv -> H1SrvOut, phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, fuel: Nat, found: Bool, +nbody: Bool, +chunked: Bool, +cl: U32, +pending: List<&2, U32>, +seen: U32, +cst: HTTP.ChunkSt, ans: U32 & List<&2, U32> & H1Resp, out: HTTP.ChunkSt & H1Cut, +head: Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>, +rev: List<&2, U32>, +m: String, +p: String, +hs: List<&2, HTTP.Hdr>, +px: H1Px) -> IO(Unit):
  match phase:
    case 0:
      (s0, r0) = got
      match fuel:
        case 0n:
          server.stream.told(~send, ~close, got, x_h1.head_cap())
        case 1n+f:
          do IO<Unit>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s0, 16384)
            loop.server(~recv, ~send, ~close, ~recvp, ~H, 1, r, acc, f, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs, px)
    case 1:
      (s1, r1) = got
      match r1:
        case Fail{e}:
          close(s1)
        case Done{+part}:
          match part:
            case Nil{}:
              close(s1)
            case h <> t:
              +acc2 = List.append(&2, U32, acc, part)
              +over = x_h1.head_over(HTTP.x_len32(acc2))
              loop.server(~recv, ~send, ~close, ~recvp, ~H, x_h1.head_phase(over), (s1, Done{Nil{}}), acc2, x_h1.fuel_cap(fuel, over), x_h1.split.test(acc2), nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs, px)
    case 2:
      match found:
        case True{}:
          loop.server(~recv, ~send, ~close, ~recvp, ~H, 3, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, server.stream.parsed(acc), rev, m, p, hs, px)
        case False{}:
          loop.server(~recv, ~send, ~close, ~recvp, ~H, 0, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs, px)
    case 3:
      match head:
        case (h3, p3):
          match h3:
            case Fail{e}:
              server.stream.stop_told(~send, ~close, got, e)
            case Done{+rh}:
              match rh:
                case HTTP.H1Head{head2, is_11}:
                  match head2:
                    case HTTP.ReqHead{+m, +p, +hs}:
                      +fr = x_h1.head_fold(hs)
                      +code = x_h1.head_fold.use(fr, is_11)
                      +ch2 = x_h1.fold_chunked(fr)
                      +cl2 = x_h1.fold_cl(fr)
                      +nb = Bool.and(Bool.or(String.eq(m, "GET"), String.eq(m, "HEAD")),
                        Bool.and(Bool.not(ch2), U32.is_eq(cl2, 0)))
                      loop.server(~recv, ~send, ~close, ~recvp, ~H, server.stream.err_phase(code), got, Nil{}, fuel, False{}, nb, ch2, cl2, p3, 0, x_h1.chunk_init(), server.stream.head_ans(~H, code, m, p, hs, nb), (x_h1.chunk_init(), H1End{Nil{}}), head, Nil{}, m, p, hs, px)
    case 4:
      match ans:
        case (a4, rev4, resp4):
          server.stream.told(~send, ~close, got, a4)
    case 5:
      match chunked:
        case True{}:
          match ans:
            case (0, rev5, resp5):
              loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.bnext(chunked, cst, pending, cl, seen), head, rev5, m, p, hs, px)
            case (1, rev5, resp5):
              do IO<Unit>:
                out5 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), m, server.safe_resp(resp5), Bool.and(x_h1.keep_open(head, hs), Bool.and(List.is_empty(&2, U32, pending), Bool.not(Bool.or(chunked, U32.is_gt(cl, 0))))), pending)
                loop.server(~recv, ~send, ~close, ~recvp, ~H, 8, out5, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, Nil{}, m, p, hs, px)
            case (a5, rev5, resp5):
              server.stream.closed(~close, got)
        case False{}:
          match ans:
            case (0, rev5, resp5):
              match px:
                case H1Px{True{}, pl, words, n}:
                  +lf = HTTP.x_pack32(pending)
                  loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, got, acc, fuel, False{}, nbody, chunked, cl, x_h1.words_of(lf), seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), frame.bclp_next(x_h1.words_of(lf), HTTP.x_rope_len(lf <> Nil{}), cl, seen, Bool.not(U32.is_gt(seen, cl)))), head, rev5, m, p, hs, x_h1.px_of_leaf(lf))
                case H1Px{False{}, pl, words, n}:
                  loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.bnext(chunked, cst, pending, cl, seen), head, rev5, m, p, hs, px)
            case (1, rev5, resp5):
              do IO<Unit>:
                out5 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), m, server.safe_resp(resp5), Bool.and(x_h1.keep_open(head, hs), Bool.and(List.is_empty(&2, U32, pending), Bool.not(Bool.or(chunked, U32.is_gt(cl, 0))))), pending)
                loop.server(~recv, ~send, ~close, ~recvp, ~H, 8, out5, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, Nil{}, m, p, hs, px)
            case (a5, rev5, resp5):
              server.stream.closed(~close, got)
    case 6:
      match out:
        case (st2, o):
          match o:
            case H1Got{+buf, +len, +fin, +rest}:
              match px:
                case H1Px{+pw, +pl, words, n}:
                  +seen2 = (seen + len : U32)
                  +fin2 = Bool.pick(Bool, Bool.and(chunked, fin), False{}, fin)
                  +pl2 = Bool.pick(U32, pw, (pl - len : U32), pl)
                  loop.server(~recv, ~send, ~close, ~recvp, ~H, 7, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen2, st2, server.stream.data_act(H(H1ReqData{buf, len, fin2, rev}), fin2), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, H1Px{pw, pl2, words, n})
            case H1Need{missing, +rest}:
              loop.server(~recv, ~send, ~close, ~recvp, ~H, 12, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, st2, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, px)
            case H1End{+rest}:
              loop.server(~recv, ~send, ~close, ~recvp, ~H, 13, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, px)
            case H1Bad{code, msg}:
              server.stream.bad(~send, ~close, got)
    case 7:
      match chunked:
        case True{}:
          match ans:
            case (0, rev7, resp7):
              loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.bnext(chunked, cst, pending, cl, seen), head, rev7, m, p, hs, px)
            case (1, rev7, resp7):
              do IO<Unit>:
                out7 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), m, server.safe_resp(resp7), Bool.and(x_h1.keep_open(head, hs), Bool.and(List.is_empty(&2, U32, pending), Bool.and(Bool.not(chunked), U32.is_eq(seen, cl)))), pending)
                loop.server(~recv, ~send, ~close, ~recvp, ~H, 8, out7, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, Nil{}, m, p, hs, px)
            case (a7, rev7, resp7):
              server.stream.closed(~close, got)
        case False{}:
          match ans:
            case (0, rev7, resp7):
              match px:
                case H1Px{True{}, +pl, words, n}:
                  loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), frame.bclp_next(pending, pl, cl, seen, Bool.not(U32.is_gt(seen, cl)))), head, rev7, m, p, hs, px)
                case H1Px{False{}, +pl, words, n}:
                  loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.bnext(chunked, cst, pending, cl, seen), head, rev7, m, p, hs, px)
            case (1, rev7, resp7):
              do IO<Unit>:
                out7 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), m, server.safe_resp(resp7), Bool.and(x_h1.keep_open(head, hs), Bool.and(List.is_empty(&2, U32, pending), Bool.and(Bool.not(chunked), U32.is_eq(seen, cl)))), pending)
                loop.server(~recv, ~send, ~close, ~recvp, ~H, 8, out7, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, Nil{}, m, p, hs, px)
            case (a7, rev7, resp7):
              server.stream.closed(~close, got)
    case 8:
      (s8, r8) = got
      match r8:
        case Fail{e}:
          server.told(~send, ~close, s8, e)
        case Done{+seed}:
          match seed:
            case Nil{}:
              loop.server(~recv, ~send, ~close, ~recvp, ~H, 0, (s8, Done{Nil{}}), Nil{}, 64n, False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, px)
            case h <> t:
              loop.server(~recv, ~send, ~close, ~recvp, ~H, 1, (s8, Done{seed}), Nil{}, 64n, False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, px)
    case 9:
      (+s9, r9) = got
      match chunked:
        case True{}:
          do IO<Unit>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s9, 16384)
            loop.server(~recv, ~send, ~close, ~recvp, ~H, 10, r, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, px)
        case False{}:
          match px:
            case H1Px{True{}, +pl, words, n}:
              do IO<Unit>:
                r : Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32> <- recvp(s9, 16384)
                loop.server(~recv, ~send, ~close, ~recvp, ~H, 10, (s9, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, x_h1.px_of(True{}, pl, r))
            case H1Px{False{}, pl, words, n}:
              do IO<Unit>:
                r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s9, 16384)
                loop.server(~recv, ~send, ~close, ~recvp, ~H, 10, r, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, px)
    case 10:
      (s10, r10) = got
      match r10:
        case Fail{e}:
          close(s10)
        case Done{+part}:
          match part:
            case Nil{}:
              match chunked:
                case True{}:
                  server.stream.closed(~close, got)
                case False{}:
                  match px:
                    case H1Px{True{}, +pl, +words, +n}:
                      match n:
                        case 0:
                          server.stream.closed(~close, got)
                        case _:
                          +pend2 = List.append(&2, U32, pending, words)
                          +pl2 = (pl + n : U32)
                          loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, (s10, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pend2, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), frame.bclp_next(pend2, pl2, cl, seen, Bool.not(U32.is_gt(seen, cl)))), head, rev, m, p, hs, H1Px{True{}, pl2, words, n})
                    case H1Px{False{}, pl, words, n}:
                      server.stream.closed(~close, got)
            case h <> t:
              match chunked:
                case True{}:
                  +pend2 = List.append(&2, U32, pending, part)
                  loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, (s10, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pend2, seen, cst, server.stream.no_ans(), frame.bnext(chunked, cst, pend2, cl, seen), head, rev, m, p, hs, px)
                case False{}:
                  match px:
                    case H1Px{False{}, pl, words, n}:
                      +pend2 = List.append(&2, U32, pending, part)
                      loop.server(~recv, ~send, ~close, ~recvp, ~H, 6, (s10, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pend2, seen, cst, server.stream.no_ans(), frame.bnext(chunked, cst, pend2, cl, seen), head, rev, m, p, hs, px)
                    case H1Px{True{}, pl, words, n}:
                      server.stream.closed(~close, got)
    case 12:
      loop.server(~recv, ~send, ~close, ~recvp, ~H, 9, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, px)
    case 13:
      loop.server(~recv, ~send, ~close, ~recvp, ~H, 7, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.data_act(H(H1ReqData{Nil{}, 0, True{}, rev}), True{}), (x_h1.chunk_init(), H1End{Nil{}}), head, rev, m, p, hs, px)
    case _:
      server.stream.closed(~close, got)

def server.start(~go: Socket -> IO(Unit), sock: Socket) -> IO(Unit):
  go(sock)

def server.spawn(~go: Socket -> IO(Unit), sock: Socket, l: Listener) ->
  IO(Listener):
  do IO<Listener>:
    x : Unit <- IO.spawn(Unit, server.start(~go, sock))
    return l

def server.conn(~go: Socket -> IO(Unit), m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  (l, r) = m
  match r:
    case Fail{e}:
      IO.pure(Listener, l)
    case Done{sock}:
      server.spawn(~go, sock, l)

def server.stream.run_byte(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1SrvEv -> H1SrvOut, sock: Socket) -> IO(Unit):
  loop.server(~recv, ~send, ~close, ~recvp, ~H, 0, (sock, Done{Nil{}}), Nil{}, 64n, False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, H1Px{False{}, 0, Nil{}, 0})

def server.stream.onp.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>),  ~H: H1SrvEv -> H1SrvOut, m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  server.conn(server.stream.run_byte(~recv, ~send, ~close, ~recvp, ~H), m)

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def server.stream.on.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit),  ~H: H1SrvEv -> H1SrvOut, m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  server.stream.onp.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), ~H, m)

def server.collect.onp.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~B: H1Req -> H1Resp, m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  server.conn(~(sock => loop.collect(~recv, ~send, ~close, ~recvp, ~B, 0, (sock, Done{Nil{}}), Nil{}, x_h1.body_fuel(), False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, (Nil{}, 0), (HTTP.Bytes{Nil{}, 0, True{}, True{}}, Nil{}))), m)

def server.accept(l: Listener) -> IO(Listener & Result<&1, &1, U32 & String, Socket>):
  TCP.accept(l)

def server.accept_secure(l: Listener, +cert: String, +key: String) -> IO(Listener & Result<&1, &1, U32 & String, Socket>):
  TLS.tls_accept_http1(l, cert, key)

def server.stream.run_packed(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1SrvEv -> H1SrvOut, sock: Socket) -> IO(Unit):
  loop.server(~recv, ~send, ~close, ~recvp, ~H, 0, (sock, Done{Nil{}}), Nil{}, 64n, False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), H1End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{}, H1Px{True{}, 0, Nil{}, 0})

def server.stream.onpp.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~recvp: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32> & U32>), ~H: H1SrvEv -> H1SrvOut, m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  server.conn(server.stream.run_packed(~recv, ~send, ~close, ~recvp, ~H), m)

def server.stream.once(~H: H1SrvEv -> H1SrvOut, l: Listener, packed: Bool) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.stream.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~H, m)
    return Unit{}

def server.stream.once_secure(~H: H1SrvEv -> H1SrvOut, l: Listener, +cert: String, +key: String, packed: Bool) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.stream.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~H, m)
    return Unit{}

@unsafe
def server.stream.on(~H: H1SrvEv -> H1SrvOut, l: Listener, packed: Bool) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.stream.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~H, m)
    z : Unit <- server.stream.on(~H, l2, packed)
    return z

@unsafe
def server.stream.on_secure(~H: H1SrvEv -> H1SrvOut, l: Listener, +cert: String, +key: String, packed: Bool) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.stream.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~H, m)
    z : Unit <- server.stream.on_secure(~H, l2, cert, key, packed)
    return z

# Public wrapper: the caller owns a byte transport, so the packed
# lane rides the Bend adapter. The owning entries call the *p
# lane with the native packed recv.
def server.collect.on.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~B: HTTP.Request -> H1Resp, m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  server.collect.onp.conn(~recv, ~send, ~close, ~(s => m => x_h1.pack_recv(~recv, s, m)), ~(req => x_h1.req_http(~B, req)), m)

def server.once(~B: HTTP.Request -> H1Resp, l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.collect.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~(req => x_h1.req_http(~B, req)), m)
    return Unit{}

def server.once_secure(~B: HTTP.Request -> H1Resp, l: Listener, +cert: String, +key: String) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.collect.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~(req => x_h1.req_http(~B, req)), m)
    return Unit{}

@unsafe
def server.on(~B: HTTP.Request -> H1Resp, l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.collect.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~(req => x_h1.req_http(~B, req)), m)
    z : Unit <- server.on(~B, l2)
    return z

@unsafe
def server.on_secure(~B: HTTP.Request -> H1Resp, l: Listener, +cert: String, +key: String) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.collect.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~(req => x_h1.req_http(~B, req)), m)
    z : Unit <- server.on_secure(~B, l2, cert, key)
    return z

def server.once_rope(~B: H1Req -> H1Resp, l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.collect.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~B, m)
    return Unit{}

def server.once_rope_secure(~B: H1Req -> H1Resp, l: Listener, +cert: String, +key: String) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.collect.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~B, m)
    return Unit{}

@unsafe
def server.on_rope(~B: H1Req -> H1Resp, l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.collect.onp.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~TCP.recv_packedn, ~B, m)
    z : Unit <- server.on_rope(~B, l2)
    return z

@unsafe
def server.on_rope_secure(~B: H1Req -> H1Resp, l: Listener, +cert: String, +key: String) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.collect.onp.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~TLS.tls_recv_packedn, ~B, m)
    z : Unit <- server.on_rope_secure(~B, l2, cert, key)
    return z

def server.open.sent(~close: Socket -> IO(Unit), ~K: Socket -> List<&2, U32> -> IO(Unit), sent: Socket & Result<&1, &1, U32 & String, Unit>, +rest: List<&2, U32>) -> IO(Unit):
  (s2, r2) = sent
  match r2:
    case Fail{e}:
      close(s2)
    case Done{u}:
      K(s2, rest)

@unsafe
def loop.open(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~H: H1Req -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), phase: U32, got: Socket & Result<&1, &1, U32 & String, List<&2, U32>>, +acc: List<&2, U32>, fuel: Nat, found: Bool, +nbody: Bool, +chunked: Bool, +cl: U32, +pending: List<&2, U32>, +seen: U32, +cst: HTTP.ChunkSt, ans: U32 & List<&2, U32> & H1Resp, out: HTTP.ChunkSt & HTTP.UnitOut, +head: Result<&1, &1, U32 & String, HTTP.H1Head> & List<&2, U32>, +rev: List<&2, HTTP.Bytes>, +m: String, +p: String, +hs: List<&2, HTTP.Hdr>) -> IO(Unit):
  match phase:
    case 0:
      (s0, r0) = got
      match fuel:
        case 0n:
          server.stream.told(~send, ~close, got, x_h1.head_cap())
        case 1n+f:
          do IO<Unit>:
            r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s0, 16384)
            loop.open(~recv, ~send, ~close, ~H, ~K, 1, r, acc, f, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs)
    case 1:
      (s1, r1) = got
      match r1:
        case Fail{e}:
          close(s1)
        case Done{+part}:
          match part:
            case Nil{}:
              close(s1)
            case h <> t:
              +acc2 = List.append(&2, U32, acc, part)
              +over = x_h1.head_over(HTTP.x_len32(acc2))
              loop.open(~recv, ~send, ~close, ~H, ~K, x_h1.head_phase(over), (s1, Done{Nil{}}), acc2, x_h1.fuel_cap(fuel, over), x_h1.split.test(acc2), nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs)
    case 2:
      match found:
        case True{}:
          loop.open(~recv, ~send, ~close, ~H, ~K, 3, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, server.stream.parsed(acc), rev, m, p, hs)
        case False{}:
          loop.open(~recv, ~send, ~close, ~H, ~K, 0, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, ans, out, head, rev, m, p, hs)
    case 3:
      match head:
        case (h3, p3):
          match h3:
            case Fail{e}:
              server.stream.stop_told(~send, ~close, got, e)
            case Done{+rh}:
              match rh:
                case HTTP.H1Head{head2, is_11}:
                  match head2:
                    case HTTP.ReqHead{+m, +p, +hs}:
                      +fr = x_h1.head_fold(hs)
                      +code = x_h1.head_fold.use(fr, is_11)
                      +ch2 = x_h1.fold_chunked(fr)
                      +cl2 = x_h1.fold_cl(fr)
                      +nb = Bool.and(Bool.or(String.eq(m, "GET"), String.eq(m, "HEAD")),
                        Bool.and(Bool.not(ch2), U32.is_eq(cl2, 0)))
                      loop.open(~recv, ~send, ~close, ~H, ~K, server.stream.err_phase(code), got, Nil{}, fuel, False{}, nb, ch2, cl2, p3, 0, x_h1.chunk_init(), (Bool.pick(U32, U32.is_eq(code, 0), server.collect.head_go(nb, ch2, cl2), code), Nil{}, H1Resp{0, Nil{}, Nil{}}), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
    case 4:
      match ans:
        case (a4, rev4, resp4):
          server.stream.told(~send, ~close, got, a4)
    case 5:
      match ans:
        case (0, rev5, resp5):
          loop.open(~recv, ~send, ~close, ~H, ~K, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.next(chunked, cst, pending, cl, seen), head, rev, m, p, hs)
        case (1, rev5, resp5):
          loop.open(~recv, ~send, ~close, ~H, ~K, 14, got, acc, fuel, False{}, nbody, chunked, cl, Nil{}, seen, cst, (Bool.pick(U32, Bool.and(x_h1.keep_open(head, hs), Bool.and(List.is_empty(&2, U32, pending), Bool.not(Bool.or(chunked, U32.is_gt(cl, 0))))), 1, 0), pending, server.safe_resp(H(H1Req{m, p, hs, rev}))), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
        case (a5, rev5, resp5):
          do IO<Unit>:
            out5b : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), "", H1Resp{413, Nil{}, Nil{}}, False{}, Nil{})
            loop.open(~recv, ~send, ~close, ~H, ~K, 8, out5b, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
    case 6:
      match out:
        case (st2, o):
          match o:
            case HTTP.Got{+chunk, +fin, +rest}:
              +seen2 = (seen + HTTP.x_len32(chunk) : U32)
              loop.open(~recv, ~send, ~close, ~H, ~K, 11, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen2, st2, (server.collect.got_route(U32.is_gt(seen2, x_h1.body_max()), chunked, fin), Nil{}, H1Resp{0, Nil{}, Nil{}}), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, HTTP.x_pack32(chunk) <> rev, m, p, hs)
            case HTTP.NeedMore{missing, +rest}:
              loop.open(~recv, ~send, ~close, ~H, ~K, 12, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, st2, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs)
            case HTTP.End{+rest}:
              loop.open(~recv, ~send, ~close, ~H, ~K, 13, got, acc, fuel, False{}, nbody, chunked, cl, rest, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs)
            case HTTP.Bad{code, msg}:
              server.stream.bad(~send, ~close, got)
    case 8:
      (s8, r8) = got
      match r8:
        case Fail{e}:
          server.told(~send, ~close, s8, e)
        case Done{+seed}:
          match seed:
            case Nil{}:
              loop.open(~recv, ~send, ~close, ~H, ~K, 0, (s8, Done{Nil{}}), Nil{}, x_h1.body_fuel(), False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{})
            case h <> t:
              loop.open(~recv, ~send, ~close, ~H, ~K, 1, (s8, Done{seed}), Nil{}, x_h1.body_fuel(), False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{})
    case 9:
      (s9, r9) = got
      do IO<Unit>:
        r : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- recv(s9, 16384)
        loop.open(~recv, ~send, ~close, ~H, ~K, 10, r, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs)
    case 10:
      (s10, r10) = got
      match r10:
        case Fail{e}:
          close(s10)
        case Done{+part}:
          match part:
            case Nil{}:
              server.told(~send, ~close, server.sock_of(got), (400, "eof"))
            case h <> t:
              +pend2 = List.append(&2, U32, pending, part)
              loop.open(~recv, ~send, ~close, ~H, ~K, 6, (s10, Done{Nil{}}), acc, fuel, False{}, nbody, chunked, cl, pend2, seen, cst, server.stream.no_ans(), frame.next(chunked, cst, pend2, cl, seen), head, rev, m, p, hs)
    case 11:
      match ans:
        case (2, rev11, resp11):
          do IO<Unit>:
            out11 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), "", H1Resp{413, Nil{}, Nil{}}, False{}, Nil{})
            loop.open(~recv, ~send, ~close, ~H, ~K, 8, out11, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
        case (1, rev11, resp11):
          loop.open(~recv, ~send, ~close, ~H, ~K, 14, got, acc, fuel, False{}, nbody, chunked, cl, Nil{}, seen, cst, (Bool.pick(U32, x_h1.keep_open(head, hs), 1, 0), pending, server.safe_resp(H(H1Req{m, p, hs, rev}))), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
        case (a11, rev11, resp11):
          loop.open(~recv, ~send, ~close, ~H, ~K, 6, got, acc, fuel, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), frame.next(chunked, cst, pending, cl, seen), head, rev, m, p, hs)
    case 12:
      match fuel:
        case 0n:
          do IO<Unit>:
            out12 : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), "", H1Resp{413, Nil{}, Nil{}}, False{}, Nil{})
            loop.open(~recv, ~send, ~close, ~H, ~K, 8, out12, Nil{}, 0n, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
        case 1n+f:
          loop.open(~recv, ~send, ~close, ~H, ~K, 9, got, acc, f, False{}, nbody, chunked, cl, pending, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, rev, m, p, hs)
    case 13:
      loop.open(~recv, ~send, ~close, ~H, ~K, 14, got, acc, fuel, False{}, nbody, chunked, cl, Nil{}, seen, cst, (Bool.pick(U32, x_h1.keep_open(head, hs), 1, 0), pending, server.safe_resp(H(H1Req{m, p, hs, rev}))), (x_h1.chunk_init(), HTTP.End{Nil{}}), head, Nil{}, m, p, hs)
    case 14:
      match ans:
        case (k, rest14, safe14):
          match safe14:
            case H1Resp{+status, +headers, +body}:
              match status:
                case 101:
                  do IO<Unit>:
                    sent : Socket & Result<&1, &1, U32 & String, Unit> <- send(server.sock_of(got), x_h1.show_resp_head(status, headers))
                    server.open.sent(~close, ~K, sent, rest14)
                case _:
                  do IO<Unit>:
                    out : Socket & Result<&1, &1, U32 & String, List<&2, U32>> <- server.respond(~recv, ~send, ~close, server.sock_of(got), m, H1Resp{status, headers, body}, U32.is_eq(k, 1), rest14)
                    loop.open(~recv, ~send, ~close, ~H, ~K, 8, out, Nil{}, 0n, False{}, nbody, chunked, cl, Nil{}, seen, cst, server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{})
    case _:
      server.stream.closed(~close, got)

def server.open.start(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~H: HTTP.Request -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), sock: Socket) -> IO(Unit):
  loop.open(~recv, ~send, ~close, ~(req => x_h1.req_http(~H, req)), ~K, 0, (sock, Done{Nil{}}), Nil{}, x_h1.body_fuel(), False{}, False{}, False{}, 0, Nil{}, 0, x_h1.chunk_init(), server.stream.no_ans(), (x_h1.chunk_init(), HTTP.End{Nil{}}), server.stream.no_head(), Nil{}, "", "", Nil{})

def server.open.conn(~recv: Socket -> U32 -> IO(Socket & Result<&1, &1, U32 & String, List<&2, U32>>), ~send: Socket -> List<&2, U32> -> IO(Socket & Result<&1, &1, U32 & String, Unit>), ~close: Socket -> IO(Unit), ~H: HTTP.Request -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), m: Listener & Result<&1, &1, U32 & String, Socket>) ->
  IO(Listener):
  server.conn(~(sock => server.open.start(~recv, ~send, ~close, ~H, ~K, sock)), m)

def server.open.once(~H: HTTP.Request -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.open.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~H, ~K, m)
    return Unit{}

def server.open.once_secure(~H: HTTP.Request -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), l: Listener, +cert: String, +key: String) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.open.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~H, ~K, m)
    return Unit{}

@unsafe
def server.open.on(~H: HTTP.Request -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), l: Listener) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept(l)
    l2 : Listener <- server.open.conn(~TCP.recv_bytes, ~TCP.send_bytes, ~Socket.close, ~H, ~K, m)
    z : Unit <- server.open.on(~H, ~K, l2)
    return z

@unsafe
def server.open.on_secure(~H: HTTP.Request -> H1Resp, ~K: Socket -> List<&2, U32> -> IO(Unit), l: Listener, +cert: String, +key: String) -> IO(Unit):
  do IO<Unit>:
    m : Listener & Result<&1, &1, U32 & String, Socket> <- server.accept_secure(l, cert, key)
    l2 : Listener <- server.open.conn(~TLS.tls_recv_bytes, ~TLS.tls_send_bytes, ~TLS.tls_close, ~H, ~K, m)
    z : Unit <- server.open.on_secure(~H, ~K, l2, cert, key)
    return z
