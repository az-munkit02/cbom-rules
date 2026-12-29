# Before you make changes

Read this file before you change a rule or the policy. Find your case. Change only the files that the case names. Then do the steps in "After every change".

## Where things are

| What | Repo | File |
|---|---|---|
| Policy: sources, status per family, dates, thresholds, strength tables | cbom-rules | `policy.json` |
| Detection rules and their tests | cbom-rules | `crypto-asset/<language>/detect-*.yaml` and `detect-*.<ext>` |
| Import list for name-only findings | cbom-rules | `crypto-imports.json` |
| Algorithm of a library default per library version | cbom-rules | `library-defaults.json` |
| Checks for rules, tests and `policy.json` | cbom-rules | `check-rules.py` |
| Map from an asset name to a family (`FAMILIES`) | cbom-extractor | `scanner/src/cbom-scan.py` |
| How the policy is applied (`assess()`, `strength_of()`) | cbom-extractor | `scanner/src/cbom-scan.py` |
| Expected status values, names with no family (`UNCLASSIFIED`) | cbom-extractor | `scanner/src/check-cbom-scan.py` |

The status of an asset comes from these steps, in this order:

1. `FAMILIES` gives the family of the name.
2. `policy.json` `strength` gives the security strength from the parameters (key size, curve, parameter set).
3. `policy.json` `overrides` can set the status from the parameters (weak key, SHA-1 or MD5 signature, AES ECB). If an override applies, the steps stop here.
4. `policy.json` `families` gives the status, note and source of the family.
5. `policy.json` `timelines` changes that status on the dates of its steps. The scan uses `--policy-date` (default: today).
6. A family with no row in `policy.json` gets `not-assessed`.

## Cases where you change only policy.json

### A1. A source changes a date

Example: a new version of NIST IR 8547 deprecates quantum-vulnerable algorithms after 2029.

1. Change the step date in `timelines.quantum_vulnerable.steps`: `"from": "2031-01-01"` becomes `"from": "2030-01-01"`. All families with `"timeline": "quantum_vulnerable"` (RSA, ECDSA, EdDSA, ECDH, DH) change together.
2. Update the source in `sources.IR`: `title`, `url`, `sha256`, `read`.
3. "After YEAR" means from January 1 of the next year. Source: SP 800-131A Rev. 3 draft, "deprecated through December 31, 2030, and disallowed after 2030".

### A2. A draft becomes final

Example: NIST publishes SP 800-131A Rev. 3 final.

1. Update `sources.R3`: `title` (remove "draft"), `stage` to `final`, `url`, `sha256`, `read`. Every string with `{R3}` shows the new title.
2. Compare the tables of the draft and the final. The content can change. Example: the IR 8547 draft (2024) gave ECDSA with 128 bits or more only "Disallowed after 2035". The final (2026) gives all ECDSA with 112 bits or more "Deprecated after 2030" too.
3. If a table changed, change the related `families`, `timelines` or `overrides` entries.

### A3. An algorithm family is broken now

Example: a paper shows a practical attack on ML-KEM. NIST has not published a document yet.

1. Add the paper or advisory to `sources`, with `"stage": "advisory"`. Example key: `ADV1`.
2. Change the family row: `families.ML-KEM.status` to `disallowed`, `note` to the reason, `source` to `{ADV1}`.
3. When NIST publishes a document, change `source` to the NIST source.
4. Hybrid names such as `X25519MLKEM768` have the family ML-KEM. They also get the new status, although the X25519 part still protects them. See B4.

### A4. A threshold changes

Example: the minimum RSA key size becomes 3072 bits.

1. Change `overrides.weak_key.rsa_min_size` from 2048 to 3072.
2. Do not add "112" to `overrides.weak_key.weak_strength` for this. That list applies to all families. It also makes SHA-224 and the P-224 curve disallowed.

### A5. An algorithm with no policy gets a policy

Example: you decide a status for ChaCha20, bcrypt, Argon2, scrypt or PBKDF2. Today they are `not-assessed` because the NIST tables do not list them.

1. Add the source to `sources`.
2. Add a row to `families`, for example `"CHACHA20": {"status": "acceptable", "note": "...", "source": "{RFC8439}"}`.
3. The family name must already be in `FAMILIES`. If it is not, see B2.

## Cases where you also change code

### B1. Only one parameter set changes

Example: only ML-KEM-512 is broken. ML-KEM-768 and ML-KEM-1024 stay safe.

`policy.json` has no field for one parameter set. The overrides are fixed kinds (weak key, signature hash, AES ECB).

1. Add a new kind of override to `assess()` in `scanner/src/cbom-scan.py`.
2. Add its data to `policy.json` `overrides`.
3. Add a test for the new override in `scanner/src/check-cbom-scan.py`.

### B2. A new family

Example: Falcon (FN-DSA) needs a status.

1. Add the family and its name pattern to `FAMILIES` in `scanner/src/cbom-scan.py`. The first pattern that matches wins, so put a specific pattern before a general one.
2. Add the family row to `policy.json` `families`.
3. Remove the names of the family from `UNCLASSIFIED` in `scanner/src/check-cbom-scan.py`. The check fails until you do this.

### B3. A timeline for only part of a family

Example: only AES-128 becomes deprecated in the future.

A timeline applies to the full family. First do B1 (a rule per parameter), then add the timeline to that rule.

### B4. A name goes to the wrong family

Examples: `HKDF_SHA256` goes to SHA2. `X25519MLKEM768` goes to ML-KEM.

1. Change the pattern order or the patterns in `FAMILIES` in `scanner/src/cbom-scan.py`.
2. A hybrid needs two families. One asset has one family today, so this needs a change to the asset model.

## Cases for detection rules

### C1. The scanner misses a use (new library API, new language form)

1. In `crypto-asset/<language>/detect-<topic>.<ext>`, add the line that the scanner misses. Put `// ruleid: <rule-id>` on the line above it. Put `// message: <expected message>` at the end of the line. Python uses `#`.
2. Run the checks. Make sure the new test fails.
3. Change or add the rule in `detect-<topic>.yaml` until the test passes.
4. Give the strength in the message when the code sets it (example: `RSA-3072`, `AES-256-Gcm`). Add a test for the form without the strength too (example: a key size in a variable gives `RSA`).

### C2. The scanner reports something that is not crypto

1. Add the line to the test file with `// ok: <rule-id>` on the line above it.
2. Make sure the test fails, then fix the rule.

### C3. The code leaves the algorithm to a library default

Examples: `jwt.sign(payload, secret)` with no `algorithm` uses HS256. Java `Cipher.getInstance("AES")` uses ECB. crypto-js below 4.2.0 uses SHA1 with 1 iteration when `CryptoJS.PBKDF2` gets no hasher (GHSA-xwcq-pm8m-c4vf), and 4.2.0 uses SHA256.

1. Read the default in the library code or measure it. Write down the version and the date. Do not take it from memory.
2. Write a rule that finds the call with no algorithm argument. Its id ends in `-default`. Its message names only the family, for example `HMAC` or `PBKDF2`. Add `// ok:` tests for the call with the algorithm set.
3. Add the rule id to `library-defaults.json`: `function` (the call), `ecosystem`, `package`, `versions` and `source`. Each version entry has the `name` of the asset, and `advisory` (a GHSA id) when that version is affected.
4. If the default is the same in all versions, give one entry with `below: null`. If it changed, list the versions as `below` X.Y.Z in rising order, with a last entry `below: null`. cbom-scan.py reads versions from npm lockfiles only.
5. The name must have a family in `FAMILIES`. `check-cbom-scan.py` fails if it has none. `check-rules.py` fails if a rule id ends in `-default` and has no entry, or the reverse.

### C4. A known miss that you cannot fix now

Put `// todoruleid: <rule-id>` on the line above the missed line. The test does not fail. Write the reason in `TODO.md` of cbom-extractor.

## After every change

Run the commands from the root of cbom-extractor.

1. Run the cbom-rules checks. They validate `policy.json`, run `opengrep test` and compare the messages:

   ```sh
   python3 scanner/rules/check-rules.py
   ```

2. Run the cbom-extractor self-check:

   ```sh
   python3 scanner/src/check-cbom-scan.py
   ```

   Some tests in this file expect a status, for example "ML-KEM-768 is pqc" or "ECDSA is deprecated on 2031-01-01". A policy change can make them fail. This is correct: the tests are the specification. Change the expected value in the same change, and only if the new value is correct.

3. For a rule change, scan the targets again and compare with the last run:

   ```sh
   python3 scanner/src/regress.py output/<new folder> --base output/<last folder>
   ```

   It exits 1 if a target lost a finding (file, line and family). Fix the rule, or explain each lost finding. It scans in the `cbom-extractor:dev` image with `cbom-scan.py` and the rules of the working tree, so the scan uses the opengrep and cipherscope of the image. It stops if the opengrep of the image is not the version in `scanner/Dockerfile`. Then build the image again: `docker build --platform linux/amd64 -t cbom-extractor:dev scanner`. It also lists the lines whose assets changed (name, family, primitive, status, advisory, dependency) in `diff.json`. Explain each change. Score the corpus with `python3 scanner/src/score-corpus.py <corpus> <cbom-result.json> <root>` and compare with the last score.
4. Commit in cbom-rules first. Push, and make sure the cbom-rules CI passes.
5. In cbom-extractor, move the submodule pointer (`git add scanner/rules`), commit, and open a pull request.
6. Before you push cbom-extractor, look at the open pull requests and the remote branches. A merged pull request deletes its branch. A push to that branch name makes the branch again.
7. Old reports keep their old status. Scan again to get the new status.

## Known gaps

1. Old reports need a new scan. A mode that applies a new policy to an old `cbom.cdx.json` without a scan does not exist yet.
2. `cbom.cdx.json` does not record the rules commit or the policy version.
