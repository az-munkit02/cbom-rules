#!/usr/bin/env python3
"""Checks the opengrep rules for message mistakes that opengrep accepts but fills wrong. Run: python3 check-rules.py"""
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

if __name__ == "__main__":
    self_test()
    root = Path(__file__).parent / "crypto-asset"
    files = sorted(root.rglob("*.yaml"))
    errors = [e for f in files for e in check_file(f)]
    print("\n".join(errors) or f"ok: {len(files)} files")
    if shutil.which("opengrep"):
        errors += ["opengrep --validate failed"] if subprocess.run(["opengrep", "scan", "--config", str(root), "--validate", "--quiet"],
                                                                   stdout=subprocess.DEVNULL).returncode else []
    else:
        print("opengrep not on PATH: rule syntax not validated")
    sys.exit(1 if errors else 0)
