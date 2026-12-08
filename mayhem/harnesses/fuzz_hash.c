/* rmlint --hash -a <algorithm> <file>: rm_hasher_main (lib/hash-utility.c) over fuzzed file
 * contents, through the hasher thread pool (lib/hasher.c), RmDigest (lib/checksum.c) and the
 * bundled digest implementations in lib/checksums/ (blake2, blake3, sha3, highwayhash,
 * metrohash, murmur3, xxhash) plus glib's md5/sha*. (metrocrc* exist only on SSE4.2 builds and ext only digests
 * external checksums, so they are not in the list: an unknown name makes rm_hasher_main exit.)
 *
 * The first input byte picks the algorithm from the list `rmlint --hash --help` prints; the
 * rest is the file that gets hashed. One hashing thread, so each run is deterministic.
 * rm_hasher_main prints the digest to stdout; stdout goes to /dev/null once at start-up. */
#include "fuzz_common.h"

#include "../../lib/hash-utility.h"

static const char *const ALGOS[] = {
    "md5",      "sha1",     "sha256",    "sha512",    "sha3-256",   "sha3-384",
    "sha3-512", "blake2s",  "blake2b",   "blake2sp",  "blake2bp",   "blake3",
    "blake3_512", "highway64", "highway128", "highway256", "metro",  "metro256",
    "xxhash",   "xxhash128", "murmur",   "cumulative", "paranoid",
};
#define N_ALGOS (sizeof(ALGOS) / sizeof(ALGOS[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int stdout_closed = 0;
    if(!stdout_closed) {
        stdout_closed = 1;
        if(!freopen("/dev/null", "w", stdout)) {
            abort();
        }
    }
    rm_fuzz_process_init();
    rm_fuzz_reset_globals();
    if(size < 1) {
        return -1;
    }

    const char *algo = ALGOS[data[0] % N_ALGOS];
    char *path = rm_fuzz_write_tmp(data + 1, size - 1, "");

    const char *argv[] = {"rmlint --hash", "-a", algo, "-t", "1", "-b", "1", path, NULL};
    int argc = (int)(sizeof(argv) / sizeof(argv[0])) - 1;
    rm_hasher_main(argc, argv);

    unlink(path);
    g_free(path);
    return 0;
}
