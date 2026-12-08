#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

GLIB_PKGS="glib-2.0 gio-unix-2.0 json-glib-1.0 blkid libelf"
OUT="$SRC"   # fuzzers land at /mayhem/<fuzzer> and /mayhem/<fuzzer>-standalone
# UBSan's -fsanitize=function is relaxed (only that check; the rest of UBSan and ASan still halt):
# rmlint dispatches every digest through RmDigestInterface, a table of function pointers typed
# `void *(*)(void)` etc. that point at functions taking concrete state types (lib/checksum.c
# rm_digest_new -> interface->new()), so the check fires on every hash of every input.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fno-sanitize=function $DEBUG_FLAGS"

# 1) The project, sanitized + coverage-instrumented, as upstream builds it (SCons). CFLAGS/LDFLAGS
#    from the environment are merged into SCons' CCFLAGS/LINKFLAGS after its own (SConstruct
#    ENV_FLAGS), so -gdwarf-3 wins over upstream's -g. FORCE=1 drops upstream's -Werror (clang 19
#    warns where upstream's CI compilers don't). DEBUG=1 O=release is upstream CI's build mode
#    (.github/workflows/linux.yaml): it defines RM_DEBUG, so the g_assert()s stay compiled in (a
#    plain release build adds -DG_DISABLE_ASSERT -DNDEBUG), at the release optimisation level.
#    Only the static library is needed for the harnesses.
#    SCons keeps its objects in-tree (*.o, .sconsign*, lib/config.h: all gitignored upstream).
CFLAGS="$FUZZ_CFLAGS -fsanitize=fuzzer-no-link" \
LDFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link" \
    scons -Q -j"$MAYHEM_JOBS" FORCE=1 DEBUG=1 O=release --without-gui librmlint.a

# 2) The harnesses: one libFuzzer binary + one standalone reproducer each, linked against the
#    sanitized librmlint.a. lsan_off.o disables only leak detection (SPEC §6.2 item 15).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/lsan_off.o
# the run-once driver is C: compile it as C so its LLVMFuzzerTestOneInput reference isn't mangled
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/standalone_main.o
# shellcheck disable=SC2086
read -r -a PKG_CFLAGS <<< "$(pkg-config --cflags $GLIB_PKGS)"
# shellcheck disable=SC2086
read -r -a PKG_LIBS <<< "$(pkg-config --libs $GLIB_PKGS)"
for h in fuzz_replay fuzz_cmdline fuzz_hash; do
    $CC $FUZZ_CFLAGS "${PKG_CFLAGS[@]}" -I"$SRC/lib" -c "mayhem/harnesses/$h.c" -o "mayhem/harnesses/$h.o"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "mayhem/harnesses/$h.o" mayhem/lsan_off.o \
        "$SRC/librmlint.a" "${PKG_LIBS[@]}" -lm -lpthread -o "$OUT/$h"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS mayhem/standalone_main.o "mayhem/harnesses/$h.o" mayhem/lsan_off.o \
        "$SRC/librmlint.a" "${PKG_LIBS[@]}" -lm -lpthread -o "$OUT/$h-standalone"
done

# 3) The test build: upstream's ./rmlint with the project's NORMAL flags (no sanitizers), which
#    upstream's pytest suite (tests/, run by mayhem/test.sh) executes from the repo root, in the
#    DEBUG=1 O=release mode upstream CI tests it in. Built last, so the in-tree objects SCons leaves
#    behind are the normal ones; a re-run rebuilds both.
env -u CFLAGS -u LDFLAGS CFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
    scons -Q -j"$MAYHEM_JOBS" FORCE=1 DEBUG=1 O=release --without-gui rmlint
test -x "$SRC/rmlint"
