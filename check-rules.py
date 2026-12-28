#!/usr/bin/env python3
"""Checks the opengrep rules: message mistakes that opengrep accepts but fills wrong, a test for every rule, expected messages. Run: python3 check-rules.py"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

VAR = re.compile(r"\$[A-Z][A-Z0-9_]*")
GROUP = re.compile(r"\(\?P<([A-Z][A-Z0-9_]*)>")
REGEX_LINE = re.compile(r"^\s*-?\s*(?:pattern-)?regex:\s*(.*)$")

def check_rule(where, text):
    lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
    messages = [l.split("message:", 1)[1].strip() for l in lines if l.lstrip().startswith("message:")]
    if len(messages) != 1 or messages[0][:1] in ("|", ">"):
        return [f"{where}: needs exactly one message on one line. check-rules.py reads rules line by line. Fix: write the message on one line."]
    message = messages[0]
    used = set(VAR.findall(message))
    errors = []
    clauses = [{f"${g}" for g in GROUP.findall(m.group(1))} for m in map(REGEX_LINE.match, lines) if m]
    captured = used & set().union(*clauses)
    for c in clauses:
        if c & captured and not captured <= c:
            errors.append(f"{where}: message uses {sorted(captured)} but one regex clause binds only {sorted(c & captured)}. "
                          "opengrep does not join named captures of different regex clauses, so a result fills only one clause's captures; "
                          "the rest stay as '$NAME' and cbom-scan.py drops that finding. "
                          "Fix: bind every message capture in each regex clause, or split the rule (one rule per value).")
            break
    names = set(VAR.findall("\n".join(lines))) | {f"${g}" for c in clauses for g in c}
    for v in sorted(used):
        for other in sorted(names):
            if other != v and v.startswith(other):
                errors.append(f"{where}: message variable {v} starts with {other}. opengrep fills {other} inside {v} (output like 'NewGCMODE'). "
                              f"Fix: rename one so that neither name starts with the other.")
    return errors

def check_file(path):
    blocks = re.split(r"(?m)^  - id: ", path.read_text())[1:]
    return [e for b in blocks for e in check_rule(f"{path}:{b.split()[0]}", b)]

def self_test():
    two_clauses = "x\n    message: $C-$MODE\n    patterns:\n      - metavariable-regex:\n          regex: ^(?P<C>aes)$\n      - metavariable-regex:\n          regex: ^(?P<MODE>GCM)$\n"
    prefix = "x\n    message: AES-$MODE\n    patterns:\n      - pattern: cipher.$M($B)\n      - metavariable-regex:\n          regex: ^New(?P<MODE>GCM)$\n"
    good = "x\n    message: AES-$MODE\n    patterns:\n      - pattern: cipher.$FUNC($B)\n      - metavariable-regex:\n          regex: ^New(?P<MODE>GCM)$\n"
    alternatives = "x\n    message: $ALG\n    pattern-either:\n      - pattern-regex: (?P<ALG>SHA256)\\(\n      - pattern-regex: (?P<ALG>MD5)\\(\n"
    assert "different regex clauses" in " ".join(check_rule("t", two_clauses))
    assert check_rule("t", alternatives) == []
    assert "starts with $M" in " ".join(check_rule("t", prefix))
    assert check_rule("t", good) == []
    assert "one line" in check_rule("t", "x\n    message: |\n      AES\n")[0]

def check_tests(root, opengrep):
    ids_of = {y: re.findall(r"(?m)^  - id: (\S+)", y.read_text()) for y in sorted(root.rglob("*.yaml"))}
    seen, errors, wanted, todo = {}, [], {}, {}
    for y, ids in ids_of.items():
        for i in ids:
            if i in seen:
                errors.append(f"{y}: rule id {i} also in {seen[i]}. Fix: give every rule a unique id.")
            seen[i] = y
        tests = [t for t in y.parent.glob(y.stem + ".*") if t.suffix not in (".yaml", ".yml")]
        if not tests:
            errors.append(f"{y}: no test file. Fix: add {y.stem}.<ext> next to it: each used line has '// ruleid: <id>' on the line above "
                          "and '// message: <expected message>' at its end; cover the algorithm with and without its strength set.")
        annotated = set()
        for t in tests:
            lines = t.read_text().splitlines()
            for n, line in enumerate(lines):
                if t2 := re.search(r"\btodoruleid:\s*(.+?)\s*$", line):
                    todo[(str(t.resolve()), n + 2)] = {x.strip() for x in t2.group(1).split(",")}
                m = re.search(r"\bruleid:\s*(.+?)\s*$", line)
                if not m:
                    continue
                annotated |= {x.strip() for x in m.group(1).split(",")}
                target = lines[n + 1] if n + 1 < len(lines) else ""
                mark = re.search(r".*\bmessage:\s*(.+?)\s*$", target)
                if not mark:
                    errors.append(f"{t}:{n + 2}: no '// message:' marker. Fix: end the line with '// message: <expected message>' (comma between several).")
                else:
                    wanted[(str(t.resolve()), n + 2)] = (set(ids), {x.strip() for x in mark.group(1).split(",")})
        for i in sorted(set(ids) - annotated):
            errors.append(f"{y}: rule {i} has no test. Fix: add a line that uses it, with '// ruleid: {i}' above it, in {y.stem}.<ext>.")
    stems = {y.with_suffix("") for y in ids_of}
    for t in sorted(root.rglob("*.*")):
        if t.suffix not in (".yaml", ".yml") and t.with_suffix("") not in stems:
            errors.append(f"{t}: test file with no rule file, so no test in it runs. Fix: add {t.stem}.yaml next to it.")
    if not opengrep:
        return errors + ["opengrep not on PATH: opengrep test and the message check did not run"]
    ci = re.search(r"releases/download/v([\d.]+)/", (root.parent / ".github/workflows/check-rules.yml").read_text()).group(1)
    local = subprocess.run([opengrep, "--version"], capture_output=True, text=True).stdout.strip()
    if local != ci:
        errors.append(f"{opengrep} is opengrep {local}, the CI and the cbom-extractor image use {ci}. "
                      f"Fix: put opengrep {ci} first on PATH, so the tests prove what the product runs.")
    test = subprocess.run([opengrep, "test", str(root)], capture_output=True, text=True)
    if test.returncode:
        out = re.sub(r"\x1b\[[0-9;]*m", "", test.stdout + test.stderr)
        errors += [l for l in out.splitlines() if "test failed" in l or "ERROR" in l] or ["opengrep test failed"]
    files = sorted({k[0] for k in wanted} | {k[0] for k in todo})
    scan = subprocess.run([opengrep, "scan", "--config", str(root), "--json", "--quiet", "--no-git-ignore", *files], capture_output=True, text=True)
    results, got = json.loads(scan.stdout)["results"], {}
    fired = {(str(Path(r["path"]).resolve()), r["start"]["line"], r["check_id"].rsplit(".", 1)[1]) for r in results}
    errors += [f"{p}:{l}: rule {i} now finds this todoruleid line. Fix: change todoruleid to ruleid and end the line with "
               "'// message: <expected message>'." for (p, l), ids in sorted(todo.items()) for i in sorted(ids) if (p, l, i) in fired]
    for r in results:
        if not VAR.search(r["extra"]["message"]):
            got.setdefault((str(Path(r["path"]).resolve()), r["start"]["line"], r["check_id"].rsplit(".", 1)[1]), set()).add(r["extra"]["message"])
    for (path, line), (ids, expected) in sorted(wanted.items()):
        actual = set().union(*[m for (p, l, i), m in got.items() if p == path and l == line and i in ids])
        if actual != expected:
            errors.append(f"{path}:{line}: message {sorted(actual)}, test expects {sorted(expected)}. "
                          "Fix the rule message (or its captures), or the marker if the rule is right.")
    return errors

STATUSES = {"acceptable", "deprecated", "disallowed", "quantum-vulnerable", "pqc"}

def check_policy(path):
    """policy.json: every {X} names a source or text, every status is known, every source can be found again."""
    p = json.loads(path.read_text())
    refs, errors = set(p["sources"]) | set(p["text"]), []

    def strings(x, where):
        if isinstance(x, str):
            yield where, x
        for k, v in x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else []:
            yield from strings(v, f"{where}.{k}")
    for where, s in strings({k: p[k] for k in ("families", "overrides", "strength", "timelines")}, "policy.json"):
        errors += [f"{where}: {{{x}}} is not in sources or text. Fix: add it there, or correct the name"
                   for x in re.findall(r"\{(\w+)\}", s) if x not in refs]
    for kind in ("families", "overrides"):
        errors += [f"policy.json {kind}.{k}: status {v['status']!r} is not one of {sorted(STATUSES)}"
                   for k, v in p[kind].items() if v["status"] not in STATUSES]
    errors += [f"policy.json sources.{k}: needs {sorted({'title', 'url', 'sha256', 'stage', 'read'} - set(v))} so the source can be checked again"
               for k, v in p["sources"].items() if {"title", "url", "sha256", "stage", "read"} - set(v)]
    errors += [f"policy.json families.{k}: timeline {v['timeline']!r} is not in timelines"
               for k, v in p["families"].items() if "timeline" in v and v["timeline"] not in p["timelines"]]
    for k, t in p["timelines"].items():
        days = [x["from"] for x in t["steps"]]
        if not all(re.fullmatch(r"\d{4}-\d{2}-\d{2}", x) for x in days) or days != sorted(days):
            errors.append(f"policy.json timelines.{k}: step dates must be YYYY-MM-DD in rising order, got {days}")
        errors += [f"policy.json timelines.{k}: status {x['status']!r} is not one of {sorted(STATUSES)}" for x in t["steps"] if x["status"] not in STATUSES]
    return errors

def check_library_defaults(path, rule_ids):
    """library-defaults.json: a rule whose id ends in -default finds a call that leaves the algorithm to the library.
    Its entry names the algorithm of that default, per library version, with the source."""
    entries = {k: v for k, v in json.loads(path.read_text()).items() if not k.startswith("_")}
    defaults = {i for i in rule_ids if i.endswith("-default")}
    errors = [f"library-defaults.json has no entry for rule {i}. Fix: add the function, the package, the default algorithm and its source"
              for i in sorted(defaults - set(entries))]
    for rule, v in entries.items():
        where = f"library-defaults.json {rule}"
        if rule not in defaults:
            errors.append(f"{where}: no rule with this id that ends in -default. Fix: name the rule that finds the call <name>-default, and use that id here")
        if not all(isinstance(v.get(k), str) and v[k] for k in ("function", "ecosystem", "package", "source")):
            errors.append(f"{where}: needs function, ecosystem, package and source (where the default was read, with the version and date)")
        below = [x.get("below") for x in v.get("versions", [])]
        if not below or below[-1] is not None or not all(re.fullmatch(r"\d+\.\d+\.\d+", b or "") for b in below[:-1]) \
                or below[:-1] != sorted(below[:-1], key=lambda b: tuple(map(int, b.split(".")))):
            errors.append(f"{where}: versions need 'below' as X.Y.Z in rising order and a last entry with below null, got {below}")
        if len(below) > 1 and v.get("ecosystem") != "npm":
            errors.append(f"{where}: cbom-scan.py reads versions from npm lockfiles only. Fix: one entry with below null, or add the lockfile reader first")
        errors += [f"{where}: version entry {x} needs a name" for x in v.get("versions", []) if not x.get("name")]
        errors += [f"{where}: advisory {x['advisory']!r} is not a GHSA id" for x in v.get("versions", [])
                   if "advisory" in x and not re.fullmatch(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}", x["advisory"])]
    return errors

if __name__ == "__main__":
    self_test()
    root = Path(__file__).parent / "crypto-asset"
    files = sorted(root.rglob("*.yaml"))
    errors = [e for f in files for e in check_file(f)]
    opengrep = shutil.which("opengrep")
    if opengrep and subprocess.run([opengrep, "scan", "--config", str(root), "--validate", "--quiet"], stdout=subprocess.DEVNULL).returncode:
        errors.append("opengrep --validate failed")
    errors += check_tests(root, opengrep)
    errors += check_policy(Path(__file__).parent / "policy.json")
    rule_ids = {i for f in files for i in re.findall(r"(?m)^  - id: (\S+)", f.read_text())}
    errors += check_library_defaults(Path(__file__).parent / "library-defaults.json", rule_ids)
    print("\n".join(errors) or f"ok: {len(files)} rule files, tests, messages, policy.json and library-defaults.json pass")
    sys.exit(1 if errors else 0)
