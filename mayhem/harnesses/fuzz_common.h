/* Shared helpers for rmlint's libFuzzer harnesses (mayhem/harnesses/fuzz_*.c). */
#ifndef RM_FUZZ_COMMON_H
#define RM_FUZZ_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* nftw, mkstemps */
#endif

#include <glib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ftw.h>

#include "../../lib/api.h"
#include "../../lib/checksum.h"
#include "../../lib/logger.h"

/* One-time process setup, the same as src/rmlint.c:main() does before parsing:
 * the log mutex and rmlint's log handler. stdin is pointed at /dev/null so that the
 * "-" / --stdin0 options (read paths from stdin) see an empty list instead of blocking. */
static void rm_fuzz_process_init(void) {
    static int done = 0;
    if(done) {
        return;
    }
    done = 1;
    RM_LOG_INIT;
    g_log_set_default_handler(rm_logger_callback, NULL);
    if(!freopen("/dev/null", "r", stdin)) {
        abort();
    }
}

/* Process-global state that options change: the logger (-v/-V, colour detection) and the
 * SSE4.2 switch for metrohash (rm_cmd_parse_args calls rm_digest_enable_sse; --no-sse).
 * Reset it before every input to the values a fresh process starts with, so an input's result
 * depends only on that input: verbosity 2 (session->verbosity_count in rm_session_init), plain
 * stderr, SSE off (lib/checksum.c RM_DIGEST_USE_SSE = 0). */
static void rm_fuzz_reset_globals(void) {
    rm_logger_set_verbosity(2);
    rm_logger_set_pretty(FALSE);
    rm_digest_enable_sse(FALSE);
}

/* Write data to a fresh file under $TMPDIR (fallback /tmp); returns a g_malloc'd path. */
static char *rm_fuzz_write_tmp(const uint8_t *data, size_t size, const char *suffix) {
    const char *tmpdir = getenv("TMPDIR");
    if(!tmpdir || !*tmpdir) {
        tmpdir = "/tmp";
    }
    char *path = g_strdup_printf("%s/rmlint-fuzz-XXXXXX%s", tmpdir, suffix);
    int fd = mkstemps(path, (int)strlen(suffix));
    if(fd < 0) {
        abort();
    }
    size_t off = 0;
    while(off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if(n <= 0) {
            abort();
        }
        off += (size_t)n;
    }
    close(fd);
    return path;
}

/* Per-input scratch working directory. rmlint writes its outputs (rmlint.sh, rmlint.json,
 * .rmlint.json, any -o FMT:relative/path) relative to the cwd when the session closes, so each input
 * runs in a fresh empty directory under $TMPDIR that is deleted afterwards: no file an input
 * writes is seen by the next one. */
static char rm_fuzz_old_cwd[4096];
static char *rm_fuzz_scratch = NULL;

static int rm_fuzz_rm_entry(const char *path, const struct stat *sb, int flag, struct FTW *ftw) {
    (void)sb;
    (void)flag;
    (void)ftw;
    remove(path);
    return 0;
}

static void rm_fuzz_enter_scratch(void) {
    if(!getcwd(rm_fuzz_old_cwd, sizeof(rm_fuzz_old_cwd))) {
        abort();
    }
    rm_fuzz_scratch = g_dir_make_tmp("rmlint-fuzz-cwd-XXXXXX", NULL);
    if(!rm_fuzz_scratch || chdir(rm_fuzz_scratch) != 0) {
        abort();
    }
}

static void rm_fuzz_leave_scratch(void) {
    if(chdir(rm_fuzz_old_cwd) != 0) {
        abort();
    }
    nftw(rm_fuzz_scratch, rm_fuzz_rm_entry, 16, FTW_DEPTH | FTW_PHYS);
    g_free(rm_fuzz_scratch);
    rm_fuzz_scratch = NULL;
}

#endif
