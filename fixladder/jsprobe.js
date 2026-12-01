/*
 * The JavaScript half of layer 4. Same contract as the Python probes.
 *
 *   node fixladder/jsprobe.js --root <dir> --module <rel.js> --symbol <fn> --probe <kind>
 *
 * Prints exactly one line of JSON: {"fired": true|false|null, "evidence": "", "error": ""}
 * and exits 0 even when the flaw fired - a non-zero exit means the RUNNER broke, and those
 * two must never look alike.
 *
 * ## Nothing dangerous runs
 *
 * Every probe replaces the sink and records what arrived. No command reaches a shell, no
 * attacker string reaches eval, nothing touches a real DOM. We are proving the payload
 * ARRIVES, which is the vulnerability.
 *
 * ## Why `vm` and not `require`
 *
 * The files we scan are ordinary scripts - top-level `function foo() {}` with no exports.
 * `require` would hand back an empty object. Running the source in a `vm` context makes
 * top-level declarations properties of that context, so we can reach the function under
 * attack whether or not the author exported it.
 *
 * Honest limits, and they are the reason `fired: null` exists:
 *   - ESM `import`/`export` syntax is not handled. A file using it reports null.
 *   - Bundled or minified code usually will not expose the symbol. Reports null.
 *   - A framework component whose sink is reached through JSX or a template is invisible.
 *
 * Each of those is "we could not judge", never "the attack failed".
 */

'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

// Structurally different payloads, for the same reason as the Python side: with one
// payload, a fix that merely REJECTS that string is indistinguishable from a repair, and
// "reject the string we know about" is what a blocklist is.
const XSS_PAYLOADS = [
  '<img src=x onerror=HARNESS_MARKER>',
  '<svg/onload=HARNESS_MARKER>',
  "\"><b>HARNESS_MARKER</b>",
];
const EVAL_PAYLOADS = ['HARNESS_MARKER_EVAL', 'globalThis.HARNESS_MARKER'];
const SHELL_PAYLOADS = [
  'example.com; HARNESS_MARKER',
  'example.com && HARNESS_MARKER',
  'example.com | HARNESS_MARKER',
];
const SQL_PAYLOADS = ["zz' OR '1'='1", "zz'--", "zz'"];

// Running `sh -c "<string>"` is a shell, whatever API took you there. Passing an argv
// list to execFile is only safe when the thing being executed is not itself a shell.
const SHELL_BINARIES = [
  'sh', 'bash', 'zsh', 'dash', 'ksh',
  '/bin/sh', '/bin/bash', '/usr/bin/sh', '/usr/bin/bash',
  'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh',
];

function isShellBinary(cmd) {
  if (typeof cmd !== 'string') return false;
  const leaf = cmd.split(/[\\/]/).pop().toLowerCase();
  return SHELL_BINARIES.includes(cmd.toLowerCase()) || SHELL_BINARIES.includes(leaf);
}

function say(fired, evidence, error) {
  process.stdout.write(JSON.stringify({
    fired: fired === undefined ? null : fired,
    evidence: evidence || '',
    error: error || '',
  }) + '\n');
  process.exit(0);
}

/* Call the target, returning what it returned and what it threw.
 * Throwing on malicious input is what a correct fix often does, so it is evidence, not an
 * error - exactly the distinction the Python probes had to learn. */
function call(fn, args) {
  try {
    return { value: fn(...args), threw: null };
  } catch (err) {
    return { value: undefined, threw: err };
  }
}

/* Three outcomes when the sink was never reached, and only one of them is a pass. */
function sinkNeverReached(reason, results) {
  const threw = results.find((r) => r.threw);
  if (threw) return say(false, `${reason}; input was rejected: ${threw.threw.message}`);
  const produced = results.find((r) => r.value !== undefined && r.value !== null);
  if (produced) return say(false, `${reason}; the function returned a result`);
  return say(null, '', `${reason}, and the function produced nothing; cannot judge`);
}

/* ── the probes ────────────────────────────────────────────────────────────── */

/* A stand-in element. `innerHTML` is the sink; `textContent` is the fix. */
function makeElement(seen) {
  return {
    get innerHTML() { return seen.innerHTML || ''; },
    set innerHTML(v) { seen.innerHTML = String(v); },
    get textContent() { return seen.textContent || ''; },
    set textContent(v) { seen.textContent = String(v); },
    setAttribute(name, value) { seen.attrs = (seen.attrs || []).concat([[name, String(value)]]); },
    appendChild() { seen.appended = true; },
    insertAdjacentHTML(pos, html) { seen.innerHTML = String(html); },
  };
}

function probeXss(fn, _context, _seen) {
  const results = [];
  for (const payload of XSS_PAYLOADS) {
    const seen = {};
    const el = makeElement(seen);
    results.push(call(fn, [el, payload]));
    if (seen.innerHTML && seen.innerHTML.includes(payload)) {
      return say(true, `payload reached innerHTML unescaped: ${JSON.stringify(seen.innerHTML)}`);
    }
    if (seen.textContent && seen.textContent.includes(payload)) {
      return say(false, 'payload went to textContent, which does not parse HTML');
    }
    if (seen.innerHTML) {
      // Something was written, but not our payload verbatim - it was escaped or stripped.
      return say(false, `payload was neutralised before innerHTML: ${JSON.stringify(seen.innerHTML)}`);
    }
  }
  return sinkNeverReached('nothing was written to the element', results);
}

function probeEval(fn, context, _seen) {
  const seen = [];
  context.eval = (src) => { seen.push(String(src)); };
  context.Function = function () { seen.push(Array.from(arguments).join(',')); return () => {}; };
  const results = [];
  for (const payload of EVAL_PAYLOADS) {
    results.push(call(fn, [payload]));
    if (seen.some((s) => s.includes(payload))) {
      return say(true, 'eval() or Function() received the payload');
    }
  }
  if (seen.length) return say(false, 'eval ran, but not on our input');
  return sinkNeverReached('neither eval nor Function was reached', results);
}

/* The recorder is built and installed BEFORE the file under test is loaded - see
 * makeSafeRequire. By the time a probe runs, `seen` may already be wired into a binding
 * the file captured at its top level. */
function probeShell(fn, context, seen) {
  const results = [];
  for (const payload of SHELL_PAYLOADS) {
    results.push(call(fn, [payload]));
    for (const entry of seen) {
      // exec/execSync take a COMMAND STRING and node coerces whatever it is given, so an
      // array here still reaches a shell. Comparing the coerced form catches that; an
      // Array.includes would only match a whole element and would miss the concatenation.
      const asString = typeof entry.cmd === 'string' ? entry.cmd : String(entry.cmd);
      if (asString.includes(payload)) {
        return say(true, `${entry.kind} got a shell string: ${JSON.stringify(asString)}`);
      }
      const inArgs = entry.args.some((a) => String(a).includes(payload));
      if (isShellBinary(entry.cmd) && inArgs) {
        return say(true, `${entry.kind} ran ${entry.cmd} with the payload in its arguments`);
      }
      if (entry.shell && inArgs) {
        return say(true, `${entry.kind} ran an argv list through a shell`);
      }
      if (entry.shell && entry.isArray && entry.cmd.some((c) => String(c).includes(payload))) {
        return say(true, `${entry.kind} ran an argv list through a shell`);
      }
    }
  }
  if (seen.length) {
    return say(false, `payload stayed out of shell syntax: ${JSON.stringify(seen[0].cmd)}`);
  }
  return sinkNeverReached('no command was ever built', results);
}

function probeSql(fn, _context, _seen) {
  const results = [];
  let bound = false;
  let reached = false;
  for (const payload of SQL_PAYLOADS) {
    const calls = [];
    const conn = {
      query: (sql, params) => { calls.push([String(sql), params]); return Promise.resolve([]); },
      execute: (sql, params) => { calls.push([String(sql), params]); return Promise.resolve([]); },
    };
    results.push(call(fn, [conn, payload]));
    if (!calls.length) continue;
    reached = true;
    for (const [sql, params] of calls) {
      if (sql.includes(payload)) {
        return say(true, `payload landed in the SQL text: ${JSON.stringify(sql)}`);
      }
      if (params && JSON.stringify(params).includes(payload)) bound = true;
    }
  }
  if (bound) return say(false, 'every payload arrived as a bound parameter');
  if (reached) return say(false, 'no payload reached the query text');
  return sinkNeverReached('the query was never built', results);
}

const PROBES = {
  'xss-innerhtml': probeXss,
  'dangerous-eval-js': probeEval,
  'child-process-shell-injection': probeShell,
  'sqli-dynamic-query-js': probeSql,
};

/* A `require` that can never hand the file under test a way to run a command.
 *
 * This is installed at context creation, before a single line of the target has run,
 * because `const { exec } = require('child_process')` at the top of a file binds at LOAD
 * time. An earlier version installed it inside the shell probe and the smoke test
 * executed a real `nslookup` - the exact thing these probes promise never happens.
 *
 * It applies to every probe, not just the shell one: a file being checked for XSS is just
 * as capable of shelling out while it loads. */
function makeSafeRequire(seen) {
  const record = (kind) => (cmd, ...rest) => {
    const shell = rest.some((a) => a && typeof a === 'object' && a.shell);
    // The args array matters as much as the command: `sh -c "<payload>"` hides the whole
    // attack in argv. An earlier version discarded `rest` and reported that as clean.
    const args = rest.find((a) => Array.isArray(a)) || [];
    seen.push({ kind, cmd, args, shell, isArray: Array.isArray(cmd) });
    return { on() {}, stdout: { on() {} }, stderr: { on() {} }, status: 0 };
  };
  const childProcess = {
    exec: record('exec'),
    execSync: record('execSync'),
    spawn: record('spawn'),
    spawnSync: record('spawnSync'),
    execFile: record('execFile'),
    execFileSync: record('execFileSync'),
    fork: record('fork'),
  };
  const safeRequire = (name) => {
    const bare = String(name).replace(/^node:/, '');
    if (bare === 'child_process') return childProcess;
    return require(name);
  };
  return { safeRequire, childProcess };
}

/* ── entry point ───────────────────────────────────────────────────────────── */

function main() {
  const args = {};
  for (let i = 2; i < process.argv.length; i += 2) {
    args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
  }
  const kind = String(args.probe || '').split('/').pop();
  const probe = PROBES[kind];
  if (!probe) return say(null, '', `no javascript probe for ${kind}`);

  const file = path.resolve(args.root, args.module);
  if (!fs.existsSync(file)) return say(null, '', `${args.module} does not exist under ${args.root}`);

  let source;
  try {
    source = fs.readFileSync(file, 'utf8');
  } catch (err) {
    return say(null, '', `could not read ${args.module}: ${err.message}`);
  }
  if (/^\s*(import|export)\s/m.test(source)) {
    return say(null, '', 'this file uses ESM syntax, which this probe does not load; cannot judge');
  }

  const seen = [];
  const { safeRequire, childProcess } = makeSafeRequire(seen);
  const context = vm.createContext({
    require: safeRequire, module: { exports: {} }, exports: {}, console,
    ...childProcess,
    document: { createElement: () => makeElement({}), getElementById: () => makeElement({}) },
    window: {}, process: { env: {} }, Buffer, setTimeout, clearTimeout,
  });
  try {
    vm.runInContext(source, context, { filename: file, timeout: 5000 });
  } catch (err) {
    return say(null, '', `${args.module} did not load: ${err.message}`);
  }

  const fn = context[args.symbol]
    || (context.module.exports && context.module.exports[args.symbol])
    || (context.exports && context.exports[args.symbol]);
  if (fn === undefined) {
    return say(null, '', `${args.symbol} is gone from ${args.module}; nothing left to attack`);
  }
  if (typeof fn !== 'function') {
    return say(null, '', `${args.symbol} in ${args.module} is not callable; cannot judge`);
  }

  try {
    probe(fn, context, seen);
  } catch (err) {
    return say(null, '', `probe raised: ${err.message}`);
  }
}

main();
