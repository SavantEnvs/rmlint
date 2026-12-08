/* rmlint --replay <file.json>: the JSON results loader (lib/replay.c) and everything a replayed
 * result reaches: the path trie, rm_traverse_file, preprocess, the shredder (with the "checksum"
 * member as an external digest), the directory merger (-T all includes duplicatedirs) and every
 * output formatter.
 *
 * Same sequence as src/rmlint.c:main(): rm_cfg_set_default, rm_session_init,
 * rm_cmd_parse_args, rm_cmd_main, rm_session_clear. The fuzz input is the replayed JSON file.
 * Replay only keeps entries that lstat() and lie under a search path given on the command line.
 * The search path is /etc: it exists in every image and the seeds name files in it. "/" would not
 * do: rmlint's search-path check (rm_cfg_is_traversed) accepts no replayed path under "/", so every
 * entry was skipped, and with -T all (duplicatedirs) every exec walked the whole filesystem.
 * --hash-uniques is left out: with it, even a single regular file goes to the shredder.
 *
 * Replay trusts each entry's "disk_id"/"inode". It inserts the path into the trie with them
 * (lib/replay.c), and rm_traverse_file -> rm_file_new inserts it again with the real st_dev/st_ino,
 * so one entry whose nonzero disk_id is not the file's real device fails
 * g_assert(curr_node->dev == dev || dev == RM_NO_DEV) in rm_trie_insert (lib/pathtricia.c): an
 * upstream input-validation gap that any results file from another host hits. The seeds therefore
 * set "disk_id": 0, "inode": 0 (RM_NO_DEV/RM_NO_INODE), so the node takes the real values; with
 * that, regular files and duplicate sets (real ones, and ones grouped by a fake "checksum") reach
 * preprocess and the shredder. The fuzzer finds the foreign-dev crash itself.
 *
 * --fake-pathindex-as-disk (a real, hidden rmlint option, lib/cmdline.c) makes the scheduler treat
 * each search path as its own disk (no_mds_mount_table), so the shredder does not depend on the
 * host's mount table. Without it, on a host whose file device is missing from rmlint's mount table
 * (Mayhem's sandbox), rm_shred_disk -> rm_mds_device_get(mds, NULL, dev) -> rm_mounts_get_disk_id
 * walks up from the NULL path and calls stat(NULL): an upstream bug, but one that killed every
 * regular-file seed before the shredder did any work, so Mayhem never got past it.
 * Every formatter writes to /dev/null: without an -o, --replay writes rmlint.replay.{sh,json} into
 * the cwd. */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rm_fuzz_process_init();
    rm_fuzz_reset_globals();
    rm_fuzz_enter_scratch();

    char *json_path = rm_fuzz_write_tmp(data, size, ".json");

    char *argv[] = {
        "rmlint", "--replay", json_path, "-T", "all", "--fake-pathindex-as-disk",
        "-o", "json:/dev/null", "-o", "csv:/dev/null", "-o", "sh:/dev/null",
        "-o", "py:/dev/null", "-o", "uniques:/dev/null", "-o", "stamp:/dev/null",
        "-o", "fdupes:/dev/null", "-o", "summary:/dev/null",
        "-V", "-V", "-V", "/etc", NULL};
    int argc = (int)(sizeof(argv) / sizeof(argv[0])) - 1;

    RmCfg cfg;
    rm_cfg_set_default(&cfg);
    RmSession session;
    rm_session_init(&session, &cfg);
    if(rm_cmd_parse_args(argc, argv, &session)) {
        rm_cmd_main(&session);
    }
    rm_session_clear(&session);

    unlink(json_path);
    g_free(json_path);
    rm_fuzz_leave_scratch();
    return 0;
}
