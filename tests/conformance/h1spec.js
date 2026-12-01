// h1spec: the H1 conformance prober (task-086). It runs the cases of
// h1spec_cases.js over raw TCP against the fixture
// (examples/http1/stress_h1.bend) and reports like h2spec: a suite, a
// numbered group tree, one line per case, a JUnit XML report, and the
// same section selectors on the command line.
import { writeFileSync } from "node:fs";

import { SUITE } from "./h1spec_suite.js";
import * as Wire from "./h1spec_wire.js";

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 18961;
const DEFAULT_TIMEOUT_S = 3;
const EXIT_OK = 0;
const EXIT_FAILED = 1;
const EXIT_ERROR = 2;
const INDENT = "  ";
const SKIPPED = 0;

/**
 * Reads the command line.
 *
 * @param {string[]} argv - The arguments after the script name.
 * @returns {{options: Object, sections: string[]}} - The parsed input.
 */
function parse_args(argv) {
  const options = {
    host: DEFAULT_HOST,
    port: DEFAULT_PORT,
    timeout_s: DEFAULT_TIMEOUT_S,
    junit: null,
    dryrun: false,
    help: false,
  };
  const sections = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case "-h":
      case "--host":
        index += 1;
        options.host = take(argv, index, arg);
        break;
      case "-p":
      case "--port":
        index += 1;
        options.port = Number(take(argv, index, arg));
        break;
      case "-o":
      case "--timeout":
        index += 1;
        options.timeout_s = Number(take(argv, index, arg));
        break;
      case "-j":
      case "--junit-report":
        index += 1;
        options.junit = take(argv, index, arg);
        break;
      case "--dryrun":
        options.dryrun = true;
        break;
      case "--help":
        options.help = true;
        break;
      default:
        if (arg.startsWith("-")) {
          throw new Error(`unknown option ${arg}`);
        } else {
          sections.push(arg);
        }
    }
  }
  return { options: options, sections: sections };
}

/**
 * Reads the value of one option.
 *
 * @param {string[]} argv - The arguments after the script name.
 * @param {number} index - The value position.
 * @param {string} option - The option name, for the error text.
 * @returns {string} - The value.
 */
function take(argv, index, option) {
  if (index >= argv.length) {
    throw new Error(`option ${option} needs a value`);
  }
  return argv[index];
}

/**
 * Rejects a port or a timeout that the runner cannot use.
 *
 * @param {Object} options - The parsed options.
 * @returns {void}
 */
function check_options(options) {
  const is_port_ok = Number.isInteger(options.port) &&
    options.port >= 1 &&
    options.port <= 65535;
  if (!is_port_ok) {
    throw new Error(`invalid port ${options.port}`);
  }
  const is_timeout_ok = Number.isInteger(options.timeout_s) &&
    options.timeout_s >= 1;
  if (!is_timeout_ok) {
    throw new Error(`invalid timeout ${options.timeout_s}`);
  }
}

/**
 * Gives the tree level of a section number: one for "1", two for
 * "1.1", as h2spec numbers its groups.
 *
 * @param {string} section - The section number.
 * @returns {number} - The level.
 */
function level_of(section) {
  return section.split(".").length;
}

/**
 * Tells whether one case id is inside the selected sections. A section
 * selects its own cases and the cases below it.
 *
 * @param {string} id - The case id, like http1/2.1/2.
 * @param {string[]} sections - The selected spec ids.
 * @returns {boolean} - True when the case must run.
 */
function is_selected(id, sections) {
  if (sections.length === 0) {
    return true;
  }
  return sections.some((want) => id === want || id.startsWith(`${want}/`));
}

/**
 * Builds the groups to run. A parent group stays when a child is
 * selected, so the report keeps the tree.
 *
 * @param {string[]} sections - The selected spec ids.
 * @returns {Array<Object>} - The groups with the selected cases.
 */
function plan(sections) {
  const groups = SUITE.groups.map((group) => {
    const group_id = `${SUITE.key}/${group.section}`;
    const tests = group.tests
      .map((test, index) => ({
        ...test,
        id: `${group_id}/${index + 1}`,
        seq: index + 1,
        seconds: 0,
        actual: null,
      }))
      .filter((test) => is_selected(test.id, sections));
    return {
      section: group.section,
      name: group.name,
      id: group_id,
      tests: tests,
    };
  });
  const has_tests = (group) => group.tests.length > 0;
  const is_kept = (group) => has_tests(group) ||
    groups.some((other) => has_tests(other) &&
      other.section.startsWith(`${group.section}.`));
  return groups.filter(is_kept);
}

/**
 * Prints one group title at its tree level.
 *
 * @param {Object} group - The group.
 * @returns {void}
 */
function print_group(group) {
  const level = level_of(group.section);
  console.log(`${INDENT.repeat(level)}${group.section}. ${group.name}`);
}

/**
 * Prints one case line, or the failure block of the case.
 *
 * @param {Object} group - The group of the case.
 * @param {Object} test - The case.
 * @returns {void}
 */
function print_case(group, test) {
  const level = level_of(group.section);
  const pad = INDENT.repeat(level + 1);
  if (test.actual === null) {
    console.log(`${pad}✔ ${test.seq}: ${test.desc}`);
    return;
  }
  console.log(`${pad}× ${test.seq}: ${test.desc}`);
  const inner = INDENT.repeat(level + 2);
  console.log(`${inner}-> RFC ${test.rfc}: ${test.req}`);
  console.log(`${inner}   Expected: ${test.want}`);
  console.log(`${inner}     Actual: ${test.actual}`);
}

/**
 * Prints the case titles only.
 *
 * @param {Array<Object>} groups - The groups to print.
 * @returns {void}
 */
function print_dry(groups) {
  console.log(SUITE.name);
  console.log("");
  for (const group of groups) {
    print_group(group);
    for (const test of group.tests) {
      const level = level_of(group.section);
      console.log(`${INDENT.repeat(level + 1)}${test.seq}: ${test.desc}`);
    }
  }
}

/**
 * Runs every selected case and prints the tree.
 *
 * @param {Array<Object>} groups - The groups to run.
 * @param {Object} options - The parsed options.
 * @returns {Promise<number>} - The run time in seconds.
 */
async function run(groups, options) {
  const ctx = {
    host: options.host,
    port: options.port,
    timeout_ms: options.timeout_s * 1000,
  };
  const started = performance.now();
  console.log(SUITE.name);
  console.log("");
  for (const group of groups) {
    print_group(group);
    for (const test of group.tests) {
      const case_started = performance.now();
      try {
        test.actual = await test.run(ctx);
      } catch (error) {
        test.actual = error.message;
      }
      test.seconds = (performance.now() - case_started) / 1000;
      print_case(group, test);
    }
    if (group.tests.length > 0) {
      console.log("");
    } else {
      // A parent group holds child groups and has no case to close.
    }
  }
  return (performance.now() - started) / 1000;
}

/**
 * Counts the cases of a run.
 *
 * @param {Array<Object>} groups - The groups of the run.
 * @returns {{total: number, passed: number, failed: number}} - Counts.
 */
function tally(groups) {
  let passed = 0;
  let failed = 0;
  for (const group of groups) {
    for (const test of group.tests) {
      if (test.actual === null) {
        passed += 1;
      } else {
        failed += 1;
      }
    }
  }
  return { total: passed + failed, passed: passed, failed: failed };
}

/**
 * Prints the failed cases a second time, as h2spec does.
 *
 * @param {Array<Object>} groups - The groups of the run.
 * @returns {void}
 */
function print_failures(groups) {
  console.log("Failures: ");
  console.log("");
  for (const group of groups) {
    const failed = group.tests.filter((test) => test.actual !== null);
    const has_failed_branch = groups.some((other) =>
      other.section.startsWith(`${group.section}.`) &&
      other.tests.some((test) => test.actual !== null));
    if (failed.length === 0 && !has_failed_branch) {
      continue;
    }
    print_group(group);
    for (const test of failed) {
      print_case(group, test);
    }
    if (failed.length > 0) {
      console.log("");
    } else {
      // The child groups print their own failures and blank line.
    }
  }
}

/**
 * Prints the time and the counts.
 *
 * @param {number} seconds - The run time.
 * @param {{total: number, passed: number, failed: number}} counts - The
 *   case counts.
 * @returns {void}
 */
function print_summary(seconds, counts) {
  console.log(`Finished in ${seconds.toFixed(4)} seconds`);
  console.log(
    `${counts.total} tests, ${counts.passed} passed, ${SKIPPED} skipped, ` +
      `${counts.failed} failed`
  );
}

/**
 * Escapes one XML text or attribute value.
 *
 * @param {string} text - The text to escape.
 * @returns {string} - The escaped text.
 */
function escape_xml(text) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/**
 * Writes the JUnit XML report. The classname attribute holds the case
 * id, so the gate can diff the failures with h1spec.expected.
 *
 * @param {string} path - The output path.
 * @param {Array<Object>} groups - The groups of the run.
 * @returns {void}
 */
function write_junit(path, groups) {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<testsuites>"];
  for (const group of groups) {
    if (group.tests.length === 0) {
      continue;
    }
    const failed = group.tests.filter((test) => test.actual !== null);
    const name = escape_xml(`${group.section}. ${group.name}`);
    const attrs = [
      `name="${name}"`,
      `package="${escape_xml(group.id)}"`,
      `id="${escape_xml(group.section)}"`,
      `tests="${group.tests.length}"`,
      `skipped="${SKIPPED}"`,
      `failures="${failed.length}"`,
      'errors="0"',
    ].join(" ");
    lines.push(`  <testsuite ${attrs}>`);
    for (const test of group.tests) {
      const case_attrs = [
        `package="${escape_xml(group.id)}"`,
        `classname="${escape_xml(test.id)}"`,
        `time="${test.seconds.toFixed(4)}"`,
      ].join(" ");
      lines.push(`    <testcase ${case_attrs}>`);
      if (test.actual !== null) {
        const body = `Expected: ${test.want} Actual: ${test.actual}`;
        lines.push(`      <failure>${escape_xml(body)}</failure>`);
      }
      lines.push("    </testcase>");
    }
    lines.push("  </testsuite>");
  }
  lines.push("</testsuites>");
  writeFileSync(path, `${lines.join("\n")}\n`);
}

/**
 * Proves that the target accepts a connection before the run, as
 * h2spec does. A dead target is a harness error, not a case failure.
 *
 * @param {string} host - The server address.
 * @param {number} port - The server port.
 * @param {number} timeout_ms - The connection timeout.
 * @returns {Promise<void>} - Resolves when the target accepts.
 */
async function probe(host, port, timeout_ms) {
  let sock = null;
  try {
    sock = await Wire.connect(host, port, timeout_ms);
  } catch (error) {
    throw new Error(`cannot connect to ${host}:${port}: ${error.message}`);
  } finally {
    if (sock !== null) {
      Wire.close(sock);
    }
  }
}

/**
 * Prints the command line help.
 *
 * @returns {void}
 */
function print_help() {
  const lines = [
    "h1spec: conformance testing tool for HTTP/1.1 servers.",
    "",
    "Usage:",
    "  h1spec [options] [section...]",
    "",
    "Options:",
    "  -h, --host <host>       Target host (default 127.0.0.1)",
    "  -p, --port <port>       Target port (default 18961)",
    "  -o, --timeout <secs>    Timeout of one case (default 3)",
    "  -j, --junit-report <p>  Path of the JUnit XML report",
    "      --dryrun            Print the case titles only",
    "      --help              Print this help and exit",
    "",
    "Sections:",
    "  http1                   Run every case",
    "  http1/2.1               Run one section",
    "  http1/2.1/2             Run one case",
  ];
  console.log(lines.join("\n"));
}

/**
 * Runs the prober.
 *
 * @returns {Promise<number>} - The process exit code.
 */
async function main() {
  const parsed = parse_args(process.argv.slice(2));
  const options = parsed.options;
  if (options.help) {
    print_help();
    return EXIT_OK;
  }
  check_options(options);
  const groups = plan(parsed.sections);
  if (groups.length === 0) {
    console.log("No matched tests found.");
    return EXIT_OK;
  }
  if (options.dryrun) {
    print_dry(groups);
    return EXIT_OK;
  }
  await probe(options.host, options.port, options.timeout_s * 1000);
  const seconds = await run(groups, options);
  const counts = tally(groups);
  if (counts.failed > 0) {
    print_failures(groups);
  }
  print_summary(seconds, counts);
  if (options.junit !== null) {
    write_junit(options.junit, groups);
  }
  if (counts.failed > 0) {
    return EXIT_FAILED;
  }
  return EXIT_OK;
}

try {
  process.exitCode = await main();
} catch (error) {
  console.log(`Error: ${error.message}`);
  process.exitCode = EXIT_ERROR;
}
