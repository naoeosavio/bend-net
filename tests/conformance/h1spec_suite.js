// h1spec_suite: the H1 case tree (task-086). One group per RFC area
// and one case per rule, as h2spec numbers its suites. The ids become
// <suite>/<section>/<number>, like http1/2.1/2.
import { CASES } from "./h1spec_cases.js";

/**
 * The H1 suite. A group with an empty test list holds child groups,
 * as in h2spec.
 */
export const SUITE = {
  key: "http1",
  name: "HTTP/1.1 Conformance Tests",
  groups: [
    { section: "1", name: "HTTP Message", tests: [] },
    {
      section: "1.1",
      name: "Start-Line",
      tests: [
        {
          desc: "Valid request-line",
          rfc: "9112 2.1",
          req: "the server answers a valid GET request.",
          want: "status 200, Content-Length: 0",
          run: CASES.request_line,
        },
        {
          desc: "Valid status-line",
          rfc: "9112 4",
          req: "a status-line is version, code, and reason phrase.",
          want: "status-line HTTP/1.1 200",
          run: CASES.status_line,
        },
        {
          desc: "HTTP/1.0 request without Host",
          rfc: "9112 3.2",
          req: "only an HTTP/1.1 request requires a Host field.",
          want: "status 200",
          run: CASES.http_10,
        },
        {
          desc: "HTTP/1.0 connection close",
          rfc: "9112 9.3",
          req: "a 1.0 request without keep-alive closes the connection.",
          want: "connection closed after the answer",
          run: CASES.http_10_close,
        },
      ],
    },
    {
      section: "1.2",
      name: "Headers",
      tests: [
        {
          desc: "Missing Host field",
          rfc: "9112 3.2",
          req: "the server MUST answer 400 to a request that lacks Host.",
          want: "status 400 and close",
          run: CASES.host_missing,
        },
        {
          desc: "Repeated Host field lines",
          rfc: "9112 3.2",
          req: "the server MUST answer 400 to two Host field lines.",
          want: "status 400 and close",
          run: CASES.host_repeated,
        },
        {
          desc: "Empty Host field",
          rfc: "9112 3.2",
          req: "the server MUST answer 400 to an invalid Host value.",
          want: "status 400 and close",
          run: CASES.host_empty,
        },
        {
          desc: "Whitespace before the colon",
          rfc: "9112 5.1",
          req: "the server MUST answer 400 to whitespace before a colon.",
          want: "status 400 and close",
          run: CASES.field_space,
        },
        {
          desc: "Field section past 16 KiB",
          rfc: "9110 5.4",
          req: "a server MUST answer 4xx past its field limit.",
          want: "status 431 and close",
          run: CASES.head_cap,
        },
      ],
    },
    { section: "2", name: "Message Framing", tests: [] },
    {
      section: "2.1",
      name: "Content-Length",
      tests: [
        {
          desc: "Valid Content-Length",
          rfc: "9112 6.3",
          req: "a valid Content-Length gives the body length.",
          want: "status 200, body hi",
          run: CASES.length_echo,
        },
        {
          desc: "Repeated Content-Length fields",
          rfc: "9110 8.6",
          req: "a recipient MAY reject repeated Content-Length values.",
          want: "status 400 and close",
          run: CASES.length_repeated,
        },
        {
          desc: "Invalid Content-Length",
          rfc: "9112 6.3",
          req: "the server MUST answer 400 to an invalid Content-Length.",
          want: "status 400 and close",
          run: CASES.length_invalid,
        },
        {
          desc: "Incomplete body at connection close",
          rfc: "9112 8",
          req: "a server MAY answer an incomplete request before it closes.",
          want: "status 400",
          run: CASES.length_eof,
        },
        {
          desc: "Content past 16 KiB",
          rfc: "9110 15.5.14",
          req: "a server answers 413 to content past its limit.",
          want: "status 413 and close",
          run: CASES.body_cap,
        },
      ],
    },
    {
      section: "2.2",
      name: "Transfer-Encoding",
      tests: [
        {
          desc: "Transfer-Encoding with Content-Length",
          rfc: "9112 6.1",
          req: "a server MAY reject both fields and MUST then close.",
          want: "status 400 and close",
          run: CASES.te_with_length,
        },
        {
          desc: "Transfer coding without final chunked",
          rfc: "9112 6.3",
          req: "a coding that does not end in chunked MUST answer 400.",
          want: "status 400 and close",
          run: CASES.te_no_chunked,
        },
      ],
    },
    {
      section: "2.3",
      name: "Chunked Coding",
      tests: [
        {
          desc: "Chunked body with chunk extension",
          rfc: "9112 7.1",
          req: "the server decodes a chunked body with an extension.",
          want: "status 200, body Wikipedia",
          run: CASES.chunked_extension,
        },
        {
          desc: "Octet after the terminal chunk",
          rfc: "9112 7.1",
          req: "the terminal chunk ends the body.",
          want: "status 400 and close",
          run: CASES.chunked_trailing,
        },
      ],
    },
    { section: "3", name: "Connection Management", tests: [] },
    {
      section: "3.1",
      name: "Persistent Connections",
      tests: [
        {
          desc: "Two requests on one connection",
          rfc: "9112 9.3",
          req: "an HTTP/1.1 connection persists.",
          want: "status 200 twice",
          run: CASES.keep_alive,
        },
        {
          desc: "Connection: close",
          rfc: "9112 9.6",
          req: "Connection: close ends the connection after the answer.",
          want: "status 200 and close",
          run: CASES.close,
        },
        {
          desc: "Connection list keeps 1.0 open",
          rfc: "9110 7.6.1",
          req: "a keep-alive item anywhere in the list persists a 1.0 connection.",
          want: "status 200 twice",
          run: CASES.keep_alive_list,
        },
        {
          desc: "Connection list closes",
          rfc: "9110 7.6.1",
          req: "a close item anywhere in the list ends the connection.",
          want: "status 200 and close",
          run: CASES.close_list,
        },
        {
          desc: "Close wins over keep-alive in one list",
          rfc: "9110 7.6.1",
          req: "close ends the connection even next to keep-alive on 1.0.",
          want: "status 200 and close",
          run: CASES.close_wins_list,
        },
        {
          desc: "Handler-requested close",
          rfc: "9112 9.6",
          req: "a handler close option closes the connection after the answer.",
          want: "status 200, Connection: close, close",
          run: CASES.force_close,
        },
      ],
    },
    {
      section: "3.2",
      name: "Pipelining",
      tests: [
        {
          desc: "Pipelined requests in order",
          rfc: "9112 9.3.2",
          req: "pipelined answers arrive in request order.",
          want: "status 200, body hi twice",
          run: CASES.pipelining,
        },
      ],
    },
    {
      section: "3.3",
      name: "Upgrade",
      tests: [
        {
          desc: "101 Switching Protocols",
          rfc: "9110 7.8",
          req: "a 101 answer MUST carry the Upgrade field.",
          want: "status 101, Upgrade: websocket, rest echo",
          run: CASES.upgrade,
        },
        {
          desc: "Upgrade after a refused upgrade",
          rfc: "9110 7.8",
          req: "an Upgrade field covers one message only.",
          want: "status 101, rest echo",
          run: CASES.upgrade_after_refusal,
        },
      ],
    },
    { section: "4", name: "Message Safety", tests: [] },
    {
      section: "4.1",
      name: "Response Splitting",
      tests: [
        {
          desc: "CRLF in a field value",
          rfc: "9112 11.1",
          req: "the server MUST NOT put CR or LF in a field value.",
          want: "status 500, no injected field",
          run: CASES.response_splitting,
        },
      ],
    },
  ],
};
