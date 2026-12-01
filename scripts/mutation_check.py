#!/usr/bin/env python3
"""Mutation check - the test that tests the tests.

A passing suite proves nothing on its own: tests that assert the wrong thing, or never
run at all, also pass. This script deliberately breaks the code in known ways and
requires the suite to NOTICE each break.

Run it whenever a test file changes, and in every phase eval.

    python scripts/mutation_check.py

Exit 0 = every mutation was caught. Exit 1 = at least one slipped through.

Note on correctness of this script itself: it decides caught/not-caught from pytest's
RETURN CODE, never by grepping stdout for "failed". An earlier version inferred the
result from a missing string and so could not distinguish "the tests passed" from
"pytest never ran" - reporting healthy tests as broken. If you change this file, keep
the return-code check.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent

# name -> (file, exact source to replace, replacement).
# Each must break a documented contract that some test claims to guard.
MUTATIONS: dict[str, tuple[str, str, str]] = {
    # -- security_pipeline.py: the backtested prioritisation core --
    "KEV demoted below dev_only": (
        "fixladder/security_pipeline.py",
        "        if in_kev:\n",
        "        if in_kev and not dev_only:\n",
    ),
    "upgrade_target: min instead of max across advisories": (
        "fixladder/security_pipeline.py",
        '        return str(max(best)) if best else "no fix published"',
        '        return str(min(best)) if best else "no fix published"',
    ),
    "upgrade_target: highest fix instead of lowest sufficient": (
        "fixladder/security_pipeline.py",
        "            if cands: best.append(cands[0])",
        "            if cands: best.append(cands[-1])",
    ),
    "EPSS escalation threshold 0.5 -> 0.99": (
        "fixladder/security_pipeline.py",
        "elif scores and max(scores) >= 0.5:",
        "elif scores and max(scores) >= 0.99:",
    ),
    "grouping key drops version (over-collapses actions)": (
        "fixladder/security_pipeline.py",
        '        k = (f["package"], f["version"], f["ecosystem"], f["dev_only"])',
        '        k = (f["package"], f["ecosystem"], f["dev_only"])',
    ),
    "documented sort order dropped": (
        "fixladder/security_pipeline.py",
        '    actions.sort(key=lambda a: (a["rank"], -(a["max_epss"] or 0), -a["n_cves"]))',
        '    actions.sort(key=lambda a: a["package"])',
    ),
    "auth/crypto context no longer escalates": (
        "fixladder/security_pipeline.py",
        '        if pkg in AUTH_CRITICAL:  ctx = "authentication / crypto"',
        '        if False:  ctx = "authentication / crypto"',
    ),
    "OSV short-response guard removed": (
        "fixladder/security_pipeline.py",
        "        if len(results) != len(batch):",
        "        if False:",
    ),
    # -- fixladder/finding.py: identity, and the "not computed" rule --
    "finding_id ignores location (versions collide)": (
        "fixladder/finding.py",
        '    payload = "\\x1f".join([asset_id, rule_id, canonical_location(location)])',
        '    payload = "\\x1f".join([asset_id, rule_id])',
    ),
    "reachable accepts any value (a guess can pass as a fact)": (
        "fixladder/finding.py",
        "        if self.reachable is not None and not isinstance(self.reachable, bool):",
        "        if False:",
    ),
    "evolve allows identity fields to change": (
        "fixladder/finding.py",
        "        if bad:",
        "        if False:",
    ),
    # -- fixladder/ledger.py: the rules the ledger enforces structurally --
    "ledger lets a model create a finding": (
        "fixladder/ledger.py",
        '        if actor.kind != "rule":',
        "        if False:",
    ),
    "ledger lets a non-human approve a fix": (
        "fixladder/ledger.py",
        "        if required and actor.kind != required:",
        "        if False:",
    ),
    "ledger allows any state transition": (
        "fixladder/ledger.py",
        "        if to_state not in allowed:",
        "        if False:",
    ),
    "exposure window uses the LAST closure, not the first": (
        "fixladder/ledger.py",
        '        done = next((r["at"] for r in rows if r["to_state"] == "DONE"), None)',
        '        done = ([r["at"] for r in rows if r["to_state"] == "DONE"] or [None])[-1]',
    ),
    "re-detecting a fixed finding is not treated as a regression": (
        "fixladder/ledger.py",
        '            if existing.state == "DONE":',
        "            if False:",
    ),
    # -- fixladder/hostconfig.py: the detection rules added in Phase 3 --
    "cron check ignores whether the job runs as root": (
        "fixladder/hostconfig.py",
        '            if not m or m.group("user") != "root":',
        "            if not m:",
    ),
    "credential check ignores file permissions (fires on every config)": (
        "fixladder/hostconfig.py",
        "                if not (mode & WORLD_READ or mode & GROUP_READ):",
        "                if False:",
    ),
    "docker check ignores tlsverify": (
        "fixladder/hostconfig.py",
        '        if tcp and not cfg.get("tlsverify"):',
        "        if tcp:",
    ),
    "default-credentials matches on the password alone": (
        "fixladder/hostconfig.py",
        "if u in users and p in passwords",
        "if p in passwords",
    ),
    "notebook check drops the open-bind requirement": (
        "fixladder/hostconfig.py",
        "                if (no_token or no_password) and open_bind:",
        "                if no_token or no_password:",
    ),
    "scan_host returns findings in unstable order": (
        "fixladder/hostconfig.py",
        "    return sorted(found, key=lambda f: f.finding_id)",
        "    return found",
    ),
    # -- fixladder/sast.py: the fail-closed contract added in Phase 4 --
    "missing semgrep reports clean instead of raising": (
        "fixladder/sast.py",
        "    if binary is None:",
        "    if False:",
    ),
    "a non-zero semgrep exit is treated as a result": (
        "fixladder/sast.py",
        "    if proc.returncode not in (0, 1):",
        "    if False:",
    ),
    "unrecognised semgrep output is read as zero findings": (
        "fixladder/sast.py",
        '    if "results" not in report:',
        "    if False:",
    ),
    "rule ids keep the machine-specific config path": (
        "fixladder/sast.py",
        '    return check_id.rsplit(".", 1)[-1] if "." in check_id else check_id',
        "    return check_id",
    ),
    "semgrep's own errors are dropped instead of reported": (
        "fixladder/sast.py",
        '        incomplete=list(report.get("errors") or []),',
        "        incomplete=[],",
    ),
    "sast findings come back in unstable order": (
        "fixladder/sast.py",
        "        findings=sorted(findings, key=lambda f: f.finding_id),",
        "        findings=findings,",
    ),
    # -- fixladder/triggers.py: the proofs of vulnerability (Phase 7, layer 4) --
    "a deleted code path counts as a fixed one": (
        "fixladder/triggers.py",
        'return TriggerOutcome(None, error=f"{symbol} never invoked a command; cannot judge")',
        'return TriggerOutcome(False, evidence="nothing happened")',
    ),
    "a probe fires on only one payload, so a blocklist passes": (
        "fixladder/triggers.py",
        "    for payload in SQLI_PAYLOADS:",
        "    for payload in SQLI_PAYLOADS[:1]:",
    ),
    "a bound parameter is treated as an injection": (
        "fixladder/triggers.py",
        '        return TriggerOutcome(False, evidence="every payload arrived as a '
        'bound parameter")',
        '        return TriggerOutcome(True, evidence="every payload arrived as a '
        'bound parameter")',
    ),
    "silence is treated as an active refusal": (
        "fixladder/triggers.py",
        "            if raised is not None:\n                rejected.append",
        "            if True:\n                rejected.append",
    ),
    "yaml.safe_load is reported as the unsafe loader": (
        "fixladder/triggers.py",
        '            if loader is None or "safe" not in name.lower():',
        "            if True:",
    ),
    "a probe crash is reported as a clean negative": (
        "fixladder/triggers.py",
        '        return TriggerOutcome(None, error=f"probe raised: {exc!r}")',
        '        return TriggerOutcome(False, evidence="probe raised")',
    ),
    # -- fixladder/jsprobe.js: the JavaScript half of layer 4 --
    "the javascript stub is installed after the file loads, so commands run for real": (
        "fixladder/jsprobe.js",
        "    require: safeRequire, module: { exports: {} }, exports: {}, console,",
        "    require, module: { exports: {} }, exports: {}, console,",
    ),
    "a gutted javascript function counts as a fixed one": (
        "fixladder/jsprobe.js",
        "  return say(null, '', `${reason}, and the function produced nothing; cannot judge`);",
        "  return say(false, `${reason}, nothing happened`);",
    ),
    "textContent is treated as an injection": (
        "fixladder/jsprobe.js",
        "      return say(false, 'payload went to textContent, which does not parse HTML');",
        "      return say(true, 'payload went to textContent, which does not parse HTML');",
    ),
    "the javascript probe fires on only one payload": (
        "fixladder/jsprobe.js",
        "  for (const payload of XSS_PAYLOADS) {",
        "  for (const payload of XSS_PAYLOADS.slice(0, 1)) {",
    ),
    "ESM syntax is silently treated as probeable": (
        "fixladder/jsprobe.js",
        "  if (/^\\s*(import|export)\\s/m.test(source)) {",
        "  if (false) {",
    ),
    # Replaced the old "argv list is treated as a shell string" mutation. It flipped a
    # `typeof` guard that only changes the verdict when the command is an ARRAY, which no
    # realistic code produces - both branches agreed on every input a test could write.
    # An uncatchable mutation can never go green, which teaches people to ignore the gate,
    # so it was swapped for the contract that line actually carries.
    "a shell wrapper in argv is not detected in javascript": (
        "fixladder/jsprobe.js",
        "      if (isShellBinary(entry.cmd) && inArgs) {",
        "      if (false) {",
    ),
    # -- fixladder/triggers.py: the gap-closing additions --
    "javascript findings stop being routed to node": (
        "fixladder/triggers.py",
        '    if Path(trigger.module).suffix.lower() in {".js", ".jsx", ".mjs", ".cjs"}:',
        "    if False:",
    ),
    "a javascript rule is not counted as having a probe": (
        "fixladder/triggers.py",
        "    return rule_id in PROBES or rule_id in JS_PROBES",
        "    return rule_id in PROBES",
    ),
    "calling a function wrongly is read as the code refusing it": (
        "fixladder/triggers.py",
        '    return isinstance(raised, TypeError) and "positional argument" in str(raised)',
        "    return False",
    ),
    "extra arguments are dropped before the call": (
        "fixladder/triggers.py",
        "        return probe(module, trigger.symbol, trigger.extra_args)",
        "        return probe(module, trigger.symbol, ())",
    ),
    # -- fixladder/advisory.py: matching an advisory to what we ship (Phase 8) --
    "a version we cannot compare is reported as safe": (
        "fixladder/advisory.py",
        "    if ecosystem not in ORDERABLE_ECOSYSTEMS:\n        return None",
        "    if ecosystem not in ORDERABLE_ECOSYSTEMS:\n        return True",
    ),
    "an unknown range verdict collapses into not-affected": (
        "fixladder/advisory.py",
        "    if unknown:",
        "    if False:",
    ),
    "the fixed version is treated as still affected": (
        "fixladder/advisory.py",
        "        return ours < high",
        "        return ours <= high",
    ),
    "a version below `introduced` is treated as affected": (
        "fixladder/advisory.py",
        "        if ours < low:\n            return False",
        "        if False:\n            return False",
    ),
    "package names are not normalised, so spellings stop matching": (
        "fixladder/advisory.py",
        '    if ecosystem == "PyPI":',
        "    if False:",
    ),
    "an advisory matches a package in a different ecosystem": (
        "fixladder/advisory.py",
        "            if item.ecosystem != affected.ecosystem or item.normalised_name() != wanted:",
        "            if item.normalised_name() != wanted:",
    ),
    "the explicit affected-version list is ignored": (
        "fixladder/advisory.py",
        "    if affected.versions and item.version in affected.versions:",
        "    if False:",
    ),
    "one flaw under two names gets two identities": (
        "fixladder/advisory.py",
        '        cves = sorted(i for i in self.all_ids() if i.upper().startswith("CVE-"))',
        "        cves = []",
    ),
    "a feed that cannot be read reports no new advisories": (
        "fixladder/advisory.py",
        "    if not target.exists():",
        "    if False:",
    ),
    # -- fixladder/wake.py: the unattended loop --
    "an advisory is matched only on its primary id, not its aliases": (
        "fixladder/wake.py",
        "        ids = list(advisory.all_ids())",
        "        ids = [advisory.advisory_id]",
    ),
    "an advisory that touches nothing leaves no trace": (
        "fixladder/wake.py",
        'log.record(advisory, "no-match", note="does not touch our inventory")',
        "pass",
    ),
    "a malformed record silently ends the night's work": (
        "fixladder/wake.py",
        '            report.errors.append(f"{advisory.advisory_id}: {exc!r}")',
        "            pass",
    ),
    "reachability is asserted rather than left uncomputed": (
        "fixladder/wake.py",
        "        reachable=None,",
        "        reachable=True,",
    ),
    "the matcher claims to be a model rather than a rule": (
        "fixladder/wake.py",
        'MATCHER = Actor(kind="rule", name="fixladder.advisory", version=ADVISORY_VERSION)',
        'MATCHER = Actor(kind="model", name="fixladder.advisory", version=ADVISORY_VERSION)',
    ),
    "an unconfirmed version match is reported as confirmed": (
        "fixladder/wake.py",
        '            "version_confirmed": match.certain,',
        '            "version_confirmed": True,',
    ),
    # -- fixladder/bundle.py: the change request a human decides from (Phase 9) --
    "a secret finding has its patch inlined after all": (
        "fixladder/bundle.py",
        '        if self.redacted:\n            return ""',
        '        if False:\n            return ""',
    ),
    "the diff is dropped, so the reviewer must open the code": (
        "fixladder/bundle.py",
        '            lines += ["```diff", self.diff().rstrip("\\n"), "```"]',
        '            lines += ["(see the branch)"]',
    ),
    "a layer that could not run is quietly omitted": (
        "fixladder/bundle.py",
        "            if layer.passed is None:\n                out.append",
        "            if False:\n                out.append",
    ),
    "a layer that never ran is not reported as missing": (
        "fixladder/bundle.py",
        "            if number not in covered:",
        "            if False:",
    ),
    "uncomputed reachability stops being a gap": (
        "fixladder/bundle.py",
        "        if self.finding.reachable is None:",
        "        if False:",
    ),
    "acceptance ignores the verdict": (
        "fixladder/bundle.py",
        "        return bool(self.verdict and self.verdict.accepted)",
        "        return True",
    ),
    "run-to-run timing is baked into the audit record": (
        "fixladder/bundle.py",
        '    return _DURATION.sub("in <duration>", detail or "")',
        '    return detail or ""',
    ),
    "the model that wrote the patch is not disclosed": (
        "fixladder/bundle.py",
        '            ("Patch written by", self.model or "not recorded"),',
        '            ("Patch written by", ""),',
    ),
    "an unproven layer is marked the same as a passing one": (
        "fixladder/bundle.py",
        'LAYER_MARK = {True: "PASS", False: "FAIL", None: "NOT PROVEN"}',
        'LAYER_MARK = {True: "PASS", False: "FAIL", None: "PASS"}',
    ),
    # -- fixladder/ladder.py: the five layers --
    "a layer that could not run stops blocking acceptance": (
        "fixladder/ladder.py",
        "    blocked = [r for r in layers if r.passed is False or "
        "(r.passed is None and r.blocking)]",
        "    blocked = [r for r in layers if r.passed is False]",
    ),
    "the ladder accepts without authorised execution": (
        "fixladder/ladder.py",
        "    if allow_execution:",
        "    if True:",
    ),
    "layer 4 accepts when the flaw never fired on the original": (
        "fixladder/ladder.py",
        "    if was.fired is not True:",
        "    if False:",
    ),
    "layer 4 treats an unjudgeable replay as a pass": (
        "fixladder/ladder.py",
        "    if now.fired is None:",
        "    if False:",
    ),
    "a model can approve at layer 5": (
        "fixladder/ladder.py",
        '        return LayerResult(5, "second opinion", None, fine, elapsed, blocking=False)',
        '        return LayerResult(5, "second opinion", True, fine, elapsed, blocking=False)',
    ),
    "layer 1 stops catching an import that fails": (
        "fixladder/ladder.py",
        "    if proc.returncode != 0:",
        "    if False:",
    ),
    "a failing test suite no longer blocks": (
        "fixladder/ladder.py",
        "    if proc.returncode == 1:",
        "    if False:",
    ),
    "the ladder no longer stops at the first failure": (
        "fixladder/ladder.py",
        "        return not (result.passed is False or "
        "(result.passed is None and result.blocking))",
        "        return True",
    ),
    "an unbuildable language is reported as building fine": (
        "fixladder/ladder.py",
        "    if not checkable:",
        "    if False:",
    ),
    # -- fixladder/model.py: the first model call --
    "a non-200 response is treated as an answer": (
        "fixladder/model.py",
        "    if status != 200:",
        "    if False:",
    ),
    "an error body returned with HTTP 200 is ignored": (
        "fixladder/model.py",
        '    if isinstance(payload.get("error"), dict):',
        "    if False:",
    ),
    "the model's private reasoning is parsed as its answer": (
        "fixladder/model.py",
        '        text=str(message.get("content") or ""),',
        '        text=str(message.get("content") or "") + str(message.get("reasoning") or ""),',
    ),
    "hitting the token ceiling is not reported as truncation": (
        "fixladder/model.py",
        '        return self.finish_reason == "length"',
        "        return False",
    ),
    "provenance records the alias we asked for, not what answered": (
        "fixladder/model.py",
        '        model=str(payload.get("model") or cfg.model),',
        "        model=cfg.model,",
    ),
    "a 1B model counts as baseline grade": (
        "fixladder/model.py",
        "    return None if size is None else size >= BASELINE_MIN_PARAMS_B",
        "    return None if size is None else True",
    ),
    # -- fixladder/fixcheck.py: the only thing allowed to accept a fix --
    "a fix is accepted without every check passing": (
        "fixladder/fixcheck.py",
        "        accepted=all(checks.values()),",
        '        accepted=checks["flaw_gone"],',
    ),
    "deleting a function counts as fixing it": (
        "fixladder/fixcheck.py",
        '    checks["not_gutted"] = not gone and not shrank and not stubbed',
        '    checks["not_gutted"] = True',
    ),
    "emptying a function body counts as fixing it": (
        "fixladder/fixcheck.py",
        "    stubbed = sorted(_newly_stubbed(rel, original, proposed))",
        "    stubbed = []",
    ),
    "a rule that still fires counts as gone": (
        "fixladder/fixcheck.py",
        '    checks["flaw_gone"] = finding.rule_id not in rules_after',
        '    checks["flaw_gone"] = True',
    ),
    "a fix that introduces a new flaw is still accepted": (
        "fixladder/fixcheck.py",
        "    appeared = sorted(rules_after - rules_before)",
        "    appeared = []",
    ),
    "an unchanged file counts as a change": (
        "fixladder/fixcheck.py",
        '    checks["is_a_change"] = bool(proposed.strip()) and proposed.strip() '
        "!= original.strip()",
        '    checks["is_a_change"] = True',
    ),
    "a fix that breaks the syntax is accepted": (
        "fixladder/fixcheck.py",
        '    checks["still_parses"] = parsed',
        '    checks["still_parses"] = True',
    ),
    "a flaw that never fired is judged anyway": (
        "fixladder/fixcheck.py",
        '    checks["flaw_was_visible_before"] = finding.rule_id in rules_before',
        '    checks["flaw_was_visible_before"] = True',
    ),
    "an uncheckable language is reported as verified": (
        "fixladder/fixcheck.py",
        "    return True, False, f\"no syntax checker for {suffix or 'this file type'}\"",
        "    return True, True, f\"no syntax checker for {suffix or 'this file type'}\"",
    ),
    # -- fixladder/agent_single.py: the baseline agent --
    "an unreachable model ends the run instead of degrading it": (
        "fixladder/agent_single.py",
        "    except ModelUnavailable as exc:",
        "    except _NeverRaised as exc:",
    ),
    "the agent decides its own fix worked": (
        "fixladder/agent_single.py",
        "    attempt.accepted = verdict.accepted",
        "    attempt.accepted = True",
    ),
    "prose is accepted as if it were code": (
        "fixladder/agent_single.py",
        "    if parsed and checkable and (symbols_for(path, original) & "
        "symbols_for(path, candidate)):",
        "    if True:",
    ),
    "the model is called for a file that is not there": (
        "fixladder/agent_single.py",
        "    if not target.is_file():",
        "    if False:",
    ),
    "a rejected fix is recorded as proposed anyway": (
        "fixladder/agent_single.py",
        '    if attempt.accepted and current is not None and current.state == "CONFIRMED":',
        '    if current is not None and current.state == "CONFIRMED":',
    ),
    "the fix proposal is attributed to a rule rather than the model": (
        "fixladder/agent_single.py",
        '            actor=Actor(kind="model", name=attempt.model or "unknown", '
        "version=AGENT_VERSION),",
        '            actor=Actor(kind="rule", name="fixladder.agent_single", '
        "version=AGENT_VERSION),",
    ),
    # -- fixladder/run.py: the seams --
    #
    # Every module underneath fails closed on its own. These guard the place where that
    # stops being true, which is never on purpose: somebody wraps a stage so the pipeline
    # "keeps going", and a dead feed starts looking like a quiet week.
    "a dependency finding is sent to the source fixer": (
        "fixladder/run.py",
        '    if location.get("kind") == "package" or not location.get("file"):',
        "    if False:",
    ),
    "a finding with no way to prove a fix is sent to the model anyway": (
        "fixladder/run.py",
        "    if trigger is None:",
        "    if False:",
    ),
    "a fix the ladder rejected is bundled anyway": (
        "fixladder/run.py",
        "    if not verdict.accepted:",
        "    if False:",
    ),
    "a rejected fix stops being reported as rejected": (
        "fixladder/run.py",
        "    if not attempt.accepted:",
        "    if False:",
    ),
    "an error on one finding no longer costs the run its clean flag": (
        "fixladder/run.py",
        "        return not self.errors and all(stage.ok for stage in self.stages)",
        "        return all(stage.ok for stage in self.stages)",
    ),
    "a finding that errored is dropped instead of reported": (
        "fixladder/run.py",
        '            result.errors.append(f"{finding.rule_id} at {where}: {exc!r}")',
        "            pass",
    ),
    "an outcome counts as handed over without a bundle": (
        "fixladder/run.py",
        "        return bool(self.bundle_id) and not self.why_it_stopped",
        "        return not self.why_it_stopped",
    ),
    "a feed is run with nowhere to record what was considered": (
        "fixladder/run.py",
        '            raise ValueError("a feed needs an AdvisoryLog to record what was considered")',
        '            log = AdvisoryLog(":memory:")',
    ),
    "the report says ok while the run is reporting errors": (
        "fixladder/run.py",
        "    went_well = not result.errors",
        "    went_well = True",
    ),
    # -- fixladder/triggers.py: pointing a probe at real code --
    "the enclosing function is guessed for a language we cannot parse": (
        "fixladder/triggers.py",
        '    if Path(relative).suffix.lower() != ".py" or line < 1:',
        "    if False:",
    ),
    "an outer function is attacked instead of the one the flaw is in": (
        "fixladder/triggers.py",
        "            if best is None or start > best[0]:",
        "            if best is None:",
    ),
    "a trigger is built for a rule that has no probe": (
        "fixladder/triggers.py",
        "    if not relative or not has_probe(finding.rule_id):",
        "    if not relative:",
    ),
    # -- fixladder/plainly.py: the flaw, explained to somebody who has never heard of it --
    #
    # These guard the half of the document a non-expert needs BEFORE the behaviour diff
    # is of any use to them. A reviewer shown three refused names, with no idea what a
    # correct repair is meant to look like, approves the change - that is measured here,
    # not assumed.
    "an unexplained rule gets a plausible generic explanation": (
        "fixladder/plainly.py",
        "    return PLAIN.get(rule_id)",
        "    return PLAIN.get(rule_id) or SQLI",
    ),
    "the plain explanation is dropped and only the rule id is shown": (
        "fixladder/bundle.py",
        "        copy = plain_for(self.finding.rule_id)",
        "        copy = None",
    ),
    "the kind of change is no longer named": (
        "fixladder/bundle.py",
        "    if now_refused and not was_refused:",
        "    if False:",
    ),
    "an input that is now refused is described as merely different": (
        "fixladder/bundle.py",
        '    if outcome.startswith("rejected:"):',
        "    if False:",
    ),
    "a value containing a pipe is escaped into a stray backslash": (
        "fixladder/bundle.py",
        '    flat = " ".join(str(text).split())',
        '    flat = " ".join(str(text).split()).replace("|", "\\\\|")',
    ),
    "what a collapsed pair now shares is no longer said": (
        "fixladder/behaviour.py",
        "                diff.collapsed.append((first.value, second.value, new_first.outcome()))",
        '                diff.collapsed.append((first.value, second.value, ""))',
    ),
    # -- fixladder/behaviour.py: what else did this change do? --
    #
    # These guard the section a NON-EXPERT reads, so the failure mode is different from
    # everywhere else in this file. A weakened ladder lets a bad fix through; a weakened
    # behaviour diff lets a bad fix through while the document says, in plain English and
    # with authority, that ordinary inputs are unaffected. The second is worse, because
    # the reader has no way to know it is wrong.
    "parameterisation is reported as a behaviour change": (
        "fixladder/behaviour.py",
        "    if params is None:",
        "    if True:",
    ),
    "a lost distinction is no longer reported": (
        "fixladder/behaviour.py",
        "            if new_first.outcome() == new_second.outcome():",
        "            if False:",
    ),
    "inputs that always agreed are reported as a lost distinction": (
        "fixladder/behaviour.py",
        "            if first.outcome() == second.outcome():",
        "            if False:",
    ),
    "a comparison that failed is reported as no change": (
        "fixladder/behaviour.py",
        "        return not self.changed and not self.collapsed and not self.error",
        "        return not self.changed and not self.collapsed",
    ),
    "a comparison that checked nothing is called usable": (
        "fixladder/behaviour.py",
        "        return not self.error and self.checked > 0",
        "        return not self.error",
    ),
    # One per entry point, because they are not independent. Unstubbing `run` alone
    # executes nothing - the real `run` goes through the still-stubbed `Popen` - but the
    # target then raises inside the observation, and a wrong observation reaches the
    # reviewer as a confident statement about their product. `Popen` is the sink itself.
    "the observer executes the command instead of recording it": (
        "fixladder/behaviour.py",
        "    sp.run = record_command  # type: ignore[assignment]",
        '    sp.run = originals["run"]  # type: ignore[assignment]',
    ),
    "the real process sink is left unstubbed": (
        "fixladder/behaviour.py",
        "    sp.Popen = record_command  # type: ignore[assignment]",
        '    sp.Popen = originals["Popen"]  # type: ignore[assignment]',
    ),
    "os.system runs for real instead of being recorded": (
        "fixladder/behaviour.py",
        "    os.system = record_command  # type: ignore[assignment]",
        '    os.system = originals["system"]  # type: ignore[assignment]',
    ),
    "the observer fetches the real URL instead of recording it": (
        "fixladder/behaviour.py",
        "        for name in web_originals:",
        "        for name in ():",
    ),
    "a stubbed sink is left in place after the observation": (
        "fixladder/behaviour.py",
        '        sp.run = originals["run"]  # type: ignore[assignment]',
        "        sp.run = record_command  # type: ignore[assignment]",
    ),
    "a rejected input is reported by its return value": (
        "fixladder/behaviour.py",
        "        if self.raised:",
        "        if False:",
    ),
    "every placeholder is filled with the first bound value": (
        "fixladder/behaviour.py",
        "                text = text.replace(placeholder, f\"'{value}'\", 1)",
        "                text = text.replace(placeholder, f\"'{value}'\")",
    ),
    "a changed outcome is no longer reported": (
        "fixladder/behaviour.py",
        "        if old.outcome() != new.outcome():",
        "        if False:",
    ),
    "a language we cannot compare fails as an import error instead of saying so": (
        "fixladder/behaviour.py",
        "    if rule_id in UNSUPPORTED:",
        "    if False:",
    ),
}


def clear_pycache() -> None:
    for path in REPO.rglob("__pycache__"):
        shutil.rmtree(path, ignore_errors=True)


# Test files cheapest-first. Nothing is ever skipped - this is only the ORDER the whole
# suite runs in, which matters because of `-x` below.
#
# MEASURED, not guessed (23 September 2026, this machine, one file per pytest run):
#
#   test_finding 1.7s · test_model 1.7s · test_build_actions 1.7s · test_adapters 1.8s
#   test_ledger 2.0s · test_hostconfig 2.6s · test_triggers 5.7s · test_sast 10.1s
#   test_behaviour 13.8s  (25 September 2026, same machine, same method)
#   test_agent_single 33.9s · test_fixcheck 89.3s · test_ladder 100.2s   (251s total)
#
# The slow ones shell out to the real Semgrep binary at about 5 seconds PER INVOCATION,
# almost all of it process startup; `check_fix` scans twice, and layer 3 runs pytest
# inside pytest. An earlier version of this list put test_triggers tenth on a guess -
# it is the seventh cheapest, and every triggers mutation was paying for 123 seconds of
# Semgrep before reaching the file that catches it. Re-measure before reordering.
FAST_FIRST = [
    "tests/test_finding.py",
    "tests/test_model.py",
    "tests/test_build_actions.py",
    "tests/test_adapters.py",
    "tests/test_ledger.py",
    "tests/test_hostconfig.py",
    "tests/test_bundle.py",
    "tests/test_advisory.py",
    "tests/test_triggers.py",
    "tests/test_sast.py",
    "tests/test_plainly.py",
    "tests/test_behaviour.py",
    "tests/test_run.py",
    "tests/test_agent_single.py",
    "tests/test_fixcheck.py",
    "tests/test_ladder.py",
]

# Which suite is most likely to catch a mutation in a given file. Running it FIRST turns
# the common case into one cheap file instead of ten, and changes no verdict: if the
# likely file does not catch it, every other file still runs behind it.
#
# This is the difference between a 68-minute check and a 43-minute one, on the same
# 64 mutations, with the same guarantee.
LIKELY_CATCHER = {
    "fixladder/security_pipeline.py": "tests/test_build_actions.py",
    "fixladder/finding.py": "tests/test_finding.py",
    "fixladder/ledger.py": "tests/test_ledger.py",
    "fixladder/hostconfig.py": "tests/test_hostconfig.py",
    "fixladder/sast.py": "tests/test_sast.py",
    "fixladder/model.py": "tests/test_model.py",
    "fixladder/fixcheck.py": "tests/test_fixcheck.py",
    "fixladder/agent_single.py": "tests/test_agent_single.py",
    "fixladder/triggers.py": "tests/test_triggers.py",
    "fixladder/advisory.py": "tests/test_advisory.py",
    "fixladder/bundle.py": "tests/test_bundle.py",
    "fixladder/wake.py": "tests/test_advisory.py",
    "fixladder/jsprobe.js": "tests/test_triggers.py",
    "fixladder/ladder.py": "tests/test_ladder.py",
    "fixladder/behaviour.py": "tests/test_behaviour.py",
    "fixladder/plainly.py": "tests/test_plainly.py",
    "fixladder/run.py": "tests/test_run.py",
}


def ordered_test_files(first: str | None = None) -> list[str]:
    """Every test file, cheapest-first, with `first` hoisted to the front if given.

    Nothing is dropped: a new file under tests/ that nobody listed still runs, at the end.
    """
    known = [rel for rel in FAST_FIRST if (REPO / rel).exists()]
    everything = sorted(p.relative_to(REPO).as_posix() for p in (REPO / "tests").glob("test_*.py"))
    ordered = known + [rel for rel in everything if rel not in known]
    if first and first in ordered:
        ordered = [first] + [rel for rel in ordered if rel != first]
    return ordered


def run_suite(first: str | None = None) -> tuple[bool, str]:
    """Return (tests_passed, summary). Decided by return code, never by string search.

    `-x` stops at the first failure. That does not change any verdict here: a mutation is
    caught when the suite fails, and the suite has already failed by then. It only avoids
    running tests whose result we no longer need.

    `first` hoists one file to the front. Also verdict-neutral, and the single biggest
    saving available: a mutation in `fixladder/ladder.py` is caught by `test_ladder.py`,
    which is the most expensive file and therefore the last one reached.
    """
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-q",
            "-x",
            "--no-header",
            "-p",
            "no:cacheprovider",
            *ordered_test_files(first),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    tail = (proc.stdout or proc.stderr or "").strip().splitlines()
    summary = tail[-1] if tail else "(no output)"
    if proc.returncode not in (0, 1):
        # 2=interrupted, 3=internal error, 4=usage error, 5=no tests collected
        raise RuntimeError(
            f"pytest did not run properly (exit {proc.returncode}): {summary}\n"
            "Fix the runner before trusting any result from this script."
        )
    return proc.returncode == 0, summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Do the tests actually catch a broken contract?")
    ap.add_argument(
        "--only",
        default=None,
        help="run only the mutations for files matching this substring, e.g. --only fixcheck. "
        "For iterating on one module; the full run is what the phase gate requires.",
    )
    args = ap.parse_args(argv)

    mutations = {
        name: spec for name, spec in MUTATIONS.items() if args.only is None or args.only in spec[0]
    }
    if not mutations:
        print(f"no mutations match --only {args.only!r}. Known files:")
        for rel in sorted({rel for rel, _, _ in MUTATIONS.values()}):
            print(f"  {rel}")
        return 1
    if args.only:
        print(f"--only {args.only!r}: {len(mutations)} of {len(MUTATIONS)} mutations.")
        print("This is NOT the full check. Run without --only before claiming a phase gate.\n")

    targets = sorted({rel for rel, _, _ in mutations.values()})
    originals = {rel: (REPO / rel).read_text(encoding="utf-8") for rel in targets}

    # mkstemp returns an OPEN fd; close it before writing or Windows locks the file.
    fd, backup_path = tempfile.mkstemp(suffix=".bak")
    os.close(fd)
    pathlib.Path(backup_path).write_text(
        "\n\n".join(f"### {rel}\n{text}" for rel, text in originals.items()),
        encoding="utf-8",
    )

    def restore() -> None:
        for rel, text in originals.items():
            (REPO / rel).write_text(text, encoding="utf-8")
        clear_pycache()

    print(f"targets:  {', '.join(targets)}")
    print("baseline: ", end="", flush=True)
    clear_pycache()
    passed, summary = run_suite()
    if not passed:
        print(f"FAIL - {summary}")
        print("\nThe suite must be green before mutations mean anything.")
        return 1
    print(f"green - {summary}")

    results: list[tuple[str, str, bool, str]] = []
    try:
        for name, (rel, old, new) in mutations.items():
            source = originals[rel]
            if old not in source:
                results.append((rel, name, False, "pattern not found - mutation is stale"))
                continue
            (REPO / rel).write_text(source.replace(old, new, 1), encoding="utf-8")
            clear_pycache()
            still_passing, summary = run_suite(LIKELY_CATCHER.get(rel))
            (REPO / rel).write_text(source, encoding="utf-8")
            results.append((rel, name, not still_passing, summary))
    finally:
        restore()

    print()
    caught = 0
    for rel, name, was_caught, summary in results:
        mark = "caught  " if was_caught else "MISSED  "
        if was_caught:
            caught += 1
        print(f"  {mark} [{rel}] {name}")
        if not was_caught:
            print(f"           -> suite still passed: {summary}")

    print(f"\n{caught}/{len(results)} mutations caught")

    print("verifying restore: ", end="", flush=True)
    passed, summary = run_suite()
    print("clean" if passed else f"*** SOURCE NOT RESTORED - {summary} ***")
    if not passed:
        print(f"originals were saved to {backup_path}")
        return 1

    if caught < len(results):
        print("\nA missed mutation means the suite does not cover that contract. Add a test.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
