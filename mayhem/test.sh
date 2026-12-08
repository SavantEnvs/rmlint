#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own functional suite: all of tests/ (pytest) over the ./rmlint that mayhem/build.sh built
# with normal flags. The tests build file trees, run ./rmlint on them and assert on its output (which
# files are duplicates/originals, sizes, checksums, replayed results, every formatter), so a no-op
# rmlint fails them. Left out, each for a stated reason:
#  * tests/test_gui: the GTK GUI (gui/, a separate python program), needs a display; upstream CI runs
#    it apart under xvfb-run. No fuzz target reaches it.
#  * -m 'not slow and not manpage': upstream's own default selection (.pytest.toml addopts; Debian's
#    pytest 8 does not read that file, so it is passed here). `slow` is too slow for the 1500 s
#    budget: in the image (16 cores) its 8 tests take 90-130 s each and two of them
#    (test_8Mlongpathfiles, test_collisions) do not finish within 300 s. `manpage` runs
#    `rmlint --show-man`, which needs the sphinx-built manpage and man(1), neither in the image.
#  * tests/test_options/test_cache.py: imports the python blake3 module, which Debian does not package.
# Tests that need a reflink filesystem or root (bind mounts) skip themselves and count as skipped.
# --timeout (pytest-timeout) turns a hang into one failed test with a report instead of losing it.
[ -x "$SRC/rmlint" ] || { echo "test.sh: $SRC/rmlint missing — mayhem/build.sh must build it" >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/rmlint-tests.XXXXXX")
trap 'rm -rf "$work"' EXIT
RM_TS_DIR="$work" PYTHONDONTWRITEBYTECODE=1 timeout 1500 python3 -m pytest -q -p no:cacheprovider \
    -n "$MAYHEM_JOBS" --timeout=300 -W ignore::pytest.PytestUnknownMarkWarning \
    -m 'not slow and not manpage' --ignore=tests/test_gui --ignore=tests/test_options/test_cache.py \
    --junitxml="$work/junit.xml" tests
rc=$?
if [ ! -s "$work/junit.xml" ]; then
  echo "test.sh: pytest produced no report (exit $rc)" >&2
  emit_ctrf pytest 0 1 0
  exit 1
fi
read -r passed failed skipped < <(python3 -I - "$work/junit.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
t = sum(int(s.get("tests", 0)) for s in suites)
f = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
k = sum(int(s.get("skipped", 0)) for s in suites)
print(t - f - k, f, k)
PY
)
# a crashed/killed pytest with a partial report still counts as a failure
if [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; then failed=1; fi

# Known-answer checks that run ./rmlint directly from this shell. upstream's tests/utils.py starts
# rmlint with a scrubbed environment (only HOME/PATH/XDG_CACHE_HOME/DEBUGINFOD_URLS), so these also
# make sure the binary under test is the one this environment runs.
check() {  # check <name> <command...>: one test, passes iff the command succeeds
  local name="$1"; shift
  if "$@"; then passed=$((passed + 1)); echo "ok   $name"; else failed=$((failed + 1)); echo "FAIL $name" >&2; fi
}
kat="$work/kat"; mkdir -p "$kat/a" "$kat/b"
printf 'duplicate payload\n' > "$kat/a/one.txt"
printf 'duplicate payload\n' > "$kat/b/two.txt"
printf 'unique\n' > "$kat/a/uniq.txt"
: > "$kat/b/empty"
(cd "$work" && "$SRC/rmlint" "$kat" -S a -o json:"$work/scan.json" >/dev/null 2>&1)
scan_ok() {
  python3 -I - "$work/scan.json" "$kat" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); k = sys.argv[2]
ents = d[1:-1]
dups = sorted((e["path"], e["is_original"]) for e in ents if e["type"] == "duplicate_file")
empties = [e["path"] for e in ents if e["type"] == "emptyfile"]
assert dups == [(k + "/a/one.txt", True), (k + "/b/two.txt", False)], dups
assert empties == [k + "/b/empty"], empties
assert d[-1]["duplicates"] == 1 and d[-1]["duplicate_sets"] == 1, d[-1]
PY
}
check "scan finds the duplicate pair, original by -S a, and the empty file" scan_ok
hash_ok() {
  local want got
  want=$(sha256sum "$kat/a/one.txt" | cut -d' ' -f1)
  got=$("$SRC/rmlint" --hash -a sha256 "$kat/a/one.txt" 2>/dev/null | cut -d' ' -f1)
  [ -n "$got" ] && [ "$got" = "$want" ]
}
check "rmlint --hash -a sha256 matches sha256sum" hash_ok
replay_ok() {
  (cd "$work" && "$SRC/rmlint" --replay "$work/scan.json" "$kat" -o json:"$work/replay.json" >/dev/null 2>&1) &&
  python3 -I - "$work/replay.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert sum(1 for e in d[1:-1] if e["type"] == "duplicate_file") == 2, d
PY
}
check "--replay of the scan reproduces the duplicate pair" replay_ok
emit_ctrf pytest "$passed" "$failed" "$skipped"
