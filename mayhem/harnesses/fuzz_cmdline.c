/* rmlint's command line: rm_cmd_parse_args (lib/cmdline.c) with fuzzed arguments. Reaches the
 * option-value parsers: sizes and size ranges (--size, --limit-mem, --clamp-low/-top,
 * --sweep-size: rm_util_size_string_to_bytes / rm_cmd_size_range_string_to_bytes), timestamps
 * (-N), lint types (-T), --rank-by/--sort-by criteria, -a, -o/-O/-c formatter pairs, --perms ...
 *
 * The input is split on NUL and newline into argv[1..] (at most 64 arguments); argv[0] is
 * "rmlint". Only parsing runs (no rm_cmd_main), so no scan or output happens.
 *
 * Arguments dropped before parsing, because rmlint's contract for them is to end or replace the
 * process rather than to parse anything: glib's help options (--help*, -h, -?) and rmlint's
 * --version and -H/--show-man all call exit(), and --show-man runs `man` via system()
 * (lib/cmdline.c rm_cmd_show_version / rm_cmd_show_manpage). A short-option cluster containing
 * 'h', '?' or 'H' is dropped for the same reason.
 *
 * Output and stamp paths are confined to the per-input scratch directory. rmlint's contract is to
 * write wherever the user tells it to: -o/-O/--output/--add-output FMT:PATH (or a bare PATH.ext) and
 * -n/--newer-than-stamp PATH all reach rm_fmt_add, which fopen(path, "w")s the file while the
 * arguments are parsed (lib/formats.c), and --backup renames an existing file at that path first.
 * An absolute or ../ path would truncate, create or rename files outside the scratch directory
 * (in $TMPDIR, $HOME, the corpus), which outlive the input and change later inputs. So the PATH
 * part of those values is replaced by its basename when it contains '/': the file lands in the
 * scratch cwd and is deleted with it, while the option, the format name and the rest of the value
 * are still fuzzed. A value can follow its option in the same argument (--output=V) or in the next
 * one (--output V, -o V, or a short-option cluster such as -vo V); every argument that may be such
 * a value is rewritten, which at worst also rewrites a '/' in an argument that was not one. */
#include "fuzz_common.h"

#define MAX_ARGS 64

static int rm_fuzz_arg_exits(const char *arg) {
    if(arg[0] != '-' || arg[1] == '\0') {
        return 0;
    }
    if(arg[1] == '-') {
        const char *name = arg + 2;
        size_t len = strcspn(name, "=");
        if(len >= 4 && strncmp(name, "help", 4) == 0) {
            return 1;
        }
        if((len == 8 && strncmp(name, "show-man", 8) == 0) ||
           (len == 7 && strncmp(name, "version", 7) == 0)) {
            return 1;
        }
        return 0;
    }
    return strpbrk(arg + 1, "h?H") != NULL;
}

/* Short options that take a value (lib/cmdline.c option tables). */
static const char RM_FUZZ_SHORT_WITH_ARG[] = "dSyTsaoOnNcCYzZqQu";
/* Of those, the ones whose value names a file rmlint opens for writing. */
static const char RM_FUZZ_SHORT_PATH[] = "oOn";

/* Replace s, in place, by the part after its last '/' ("_" if that is empty). */
static void rm_fuzz_confine_path(char *s) {
    char *slash = strrchr(s, '/');
    if(slash == NULL) {
        return;
    }
    memmove(s, slash + 1, strlen(slash + 1) + 1);
    if(*s == '\0') {
        strcpy(s, "_");
    }
}

/* An -o/-O value is FMT:PATH, or a bare name whose extension is the format and which is itself
 * the path (lib/cmdline.c rm_cmd_parse_output_pair); a -n value is a PATH. Confining the part
 * after the first ':' (or the whole value) covers all three. */
static void rm_fuzz_confine_value(char *v) {
    char *colon = strchr(v, ':');
    rm_fuzz_confine_path(colon ? colon + 1 : v);
}

/* Confine every path value in argv[1..argc-1], see the header comment. */
static void rm_fuzz_confine_outputs(int argc, char **argv) {
    int pending = 0; /* how many following arguments may be a path value */
    for(int i = 1; i < argc; i++) {
        char *arg = argv[i];
        if(pending > 0) {
            pending--;
            rm_fuzz_confine_value(arg);
            continue;
        }
        if(arg[0] != '-' || arg[1] == '\0') {
            continue;
        }
        if(arg[1] == '-') {
            const char *name = arg + 2;
            size_t len = strcspn(name, "=");
            int is_path = (len == 6 && strncmp(name, "output", 6) == 0) ||
                          (len == 10 && strncmp(name, "add-output", 10) == 0) ||
                          (len == 16 && strncmp(name, "newer-than-stamp", 16) == 0);
            if(is_path) {
                if(name[len] == '=') {
                    rm_fuzz_confine_value(arg + 2 + len + 1);
                } else {
                    pending = 1;
                }
            }
            continue;
        }
        /* Short-option cluster: if it holds a path option, any value it consumes from the next
         * arguments may be a path, and so may the rest of the cluster after that option. */
        char *first = strpbrk(arg + 1, RM_FUZZ_SHORT_PATH);
        if(first == NULL) {
            continue;
        }
        if(first[1] != '\0') {
            rm_fuzz_confine_value(first + 1);
        }
        for(const char *c = arg + 1; *c; c++) {
            if(strchr(RM_FUZZ_SHORT_WITH_ARG, *c)) {
                pending++;
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rm_fuzz_process_init();
    rm_fuzz_reset_globals();
    rm_fuzz_enter_scratch();

    char *buf = g_malloc(size + 1);
    memcpy(buf, data, size);
    buf[size] = '\0';

    char *argv[MAX_ARGS + 2];
    int argc = 0;
    argv[argc++] = "rmlint";
    char *p = buf, *end = buf + size;
    while(p <= end && argc <= MAX_ARGS) {
        char *tok = p;
        while(p < end && *p != '\0' && *p != '\n') {
            p++;
        }
        *p = '\0';
        p++;
        if(!rm_fuzz_arg_exits(tok)) {
            argv[argc++] = tok;
        }
    }
    argv[argc] = NULL;
    rm_fuzz_confine_outputs(argc, argv);

    /* g_option_context_parse permutes/edits argv: hand it a copy of the pointer array. */
    char **args = g_memdup2(argv, sizeof(char *) * (argc + 1));

    RmCfg cfg;
    rm_cfg_set_default(&cfg);
    RmSession session;
    rm_session_init(&session, &cfg);
    rm_cmd_parse_args(argc, args, &session);
    rm_session_clear(&session);

    g_free(args);
    g_free(buf);
    rm_fuzz_leave_scratch();
    return 0;
}
