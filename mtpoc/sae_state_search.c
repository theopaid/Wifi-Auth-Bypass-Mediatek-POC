/* Recover the 32-bit RandomByte LFSR state from one AP SAE commit scalar.
 *
 * The generator is linear over GF(2), so the 512 output bits (rand || mask) of any state are the XOR of
 * precomputed rows for the set bits of that state.  States are enumerated in binary-reflected Gray-code
 * order, so each candidate costs one row XOR (8 x 64-bit) plus the scalar check:
 *
 *     (rand + mask) mod r == commit-scalar        (r = order of P-256, group 19)
 *
 * Build:  cc -O3 -std=c11 -pthread -o sae_state_search sae_state_search.c
 * Usage:  sae_state_search --scalar <64 hex digits> [--threads N] [--limit N] [--all] [--no-progress]
 *
 * Prints "FOUND 0x........" for every matching state on stdout. Exit status: 0 = found, 2 = no match.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include <unistd.h>

#define TAP32 0xC000002Bu          /* (0x4000002b | 0x80000000); bit 31 is free after the shift */
#define NWORDS 8                   /* 64 output bytes = rand (words 0..3) || mask (words 4..7), big-endian */

/* r = ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551, little-endian limbs */
static const uint64_t R_LIMB[4] = {
    0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL, 0xffffffffffffffffULL, 0xffffffff00000000ULL
};

static uint64_t g_rows[32][NWORDS];   /* output stream of each basis state, 8 big-endian 64-bit words */
static uint64_t g_scalar[4];          /* target scalar, little-endian limbs */
static atomic_int g_stop;
static atomic_int g_done;
static atomic_ullong g_tested;
static uint64_t g_total;
static int g_all;
static int g_matches;
static pthread_mutex_t g_print_lock = PTHREAD_MUTEX_INITIALIZER;

static inline uint32_t lfsr_step(uint32_t s) {
    uint32_t lsb = s & 1u;
    s >>= 1;
    if (lsb) s ^= TAP32;
    return s;
}

static void direct_stream(uint32_t s, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t b = 0;
        for (int k = 0; k < 8; k++) {
            uint32_t lsb = s & 1u;
            s = lfsr_step(s);
            b = (uint8_t)((b << 1) | lsb);
        }
        out[i] = b;
    }
}

static void make_rows(void) {
    for (int bit = 0; bit < 32; bit++) {
        uint8_t stream[64];
        direct_stream(1u << bit, stream, sizeof(stream));
        for (int w = 0; w < NWORDS; w++) {
            uint64_t v = 0;
            for (int k = 0; k < 8; k++) v = (v << 8) | stream[w * 8 + k];
            g_rows[bit][w] = v;
        }
    }
}

static void row_xor(uint64_t o[NWORDS], int bit) {
    for (int w = 0; w < NWORDS; w++) o[w] ^= g_rows[bit][w];
}

static inline uint64_t addc64(uint64_t a, uint64_t b, uint64_t *carry) {
    uint64_t s = a + b;
    uint64_t c1 = s < a;
    uint64_t t = s + *carry;
    uint64_t c2 = t < s;
    *carry = c1 | c2;
    return t;
}

static inline uint64_t subb64(uint64_t a, uint64_t b, uint64_t *borrow) {
    uint64_t t = a - b;
    uint64_t b1 = a < b;
    uint64_t u = t - *borrow;
    uint64_t b2 = t < *borrow;
    *borrow = b1 | b2;
    return u;
}

/* rand = o[3..0], mask = o[7..4] (each big-endian word order); test (rand + mask) mod r == scalar. */
static inline int candidate_is(const uint64_t o[NWORDS]) {
    uint64_t c = 0;
    uint64_t l0 = addc64(o[3], o[7], &c);
    uint64_t l1 = addc64(o[2], o[6], &c);
    uint64_t l2 = addc64(o[1], o[5], &c);
    uint64_t l3 = addc64(o[0], o[4], &c);
    int ge = c != 0;
    if (!ge) {
        if (l3 != R_LIMB[3]) ge = l3 > R_LIMB[3];
        else if (l2 != R_LIMB[2]) ge = l2 > R_LIMB[2];
        else if (l1 != R_LIMB[1]) ge = l1 > R_LIMB[1];
        else ge = l0 >= R_LIMB[0];
    }
    if (ge) {
        uint64_t b = 0;
        l0 = subb64(l0, R_LIMB[0], &b);
        l1 = subb64(l1, R_LIMB[1], &b);
        l2 = subb64(l2, R_LIMB[2], &b);
        l3 = subb64(l3, R_LIMB[3], &b);
    }
    return l0 == g_scalar[0] && l1 == g_scalar[1] && l2 == g_scalar[2] && l3 == g_scalar[3];
}

typedef struct {
    uint64_t start, end;               /* Gray-code index range [start, end) */
} task_t;

static void *search_range(void *arg) {
    task_t *t = (task_t *)arg;
    uint32_t g = (uint32_t)(t->start ^ (t->start >> 1));
    uint64_t o[NWORDS] = {0};
    for (int bit = 0; bit < 32; bit++) if ((g >> bit) & 1u) row_xor(o, bit);
    uint64_t i = t->start;
    uint64_t done = 0;
    while (i < t->end) {
        if (candidate_is(o)) {
            pthread_mutex_lock(&g_print_lock);
            printf("FOUND 0x%08" PRIx32 "\n", g);
            fflush(stdout);
            g_matches++;
            pthread_mutex_unlock(&g_print_lock);
            if (!g_all) {
                atomic_store(&g_stop, 1);
                break;
            }
        }
        i++;
        done++;
        if ((done & 0xFFFFFu) == 0) {            /* every 2^20 candidates */
            atomic_fetch_add(&g_tested, done);
            done = 0;
            if (atomic_load(&g_stop)) break;
        }
        if (i < t->end) {
            int bit = __builtin_ctzll(i);
            g ^= 1u << bit;
            row_xor(o, bit);
        }
    }
    atomic_fetch_add(&g_tested, done);
    return NULL;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void *progress(void *arg) {
    (void)arg;
    double t0 = now_sec();
    int shown = -1;
    while (!atomic_load(&g_done) && !atomic_load(&g_stop)) {
        struct timespec ts = {0, 200 * 1000 * 1000};
        nanosleep(&ts, NULL);
        uint64_t done = atomic_load(&g_tested);
        double dt = now_sec() - t0;
        if (dt <= 0 || g_total == 0) continue;
        double rate = done / dt;
        int step = (int)(10.0 * done / g_total);       /* one line per 10%: at most ten lines */
        if (step > shown) {
            shown = step;
            fprintf(stderr, "  %3d%%  %.0f Mstates/s  ETA %.0f s\n", step * 10,
                    rate / 1e6, rate > 0 ? (g_total - done) / rate : 0.0);
        }
    }
    return NULL;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_scalar(const char *hex) {
    uint8_t b[32];
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    if (strlen(hex) != 64) return 0;
    for (int i = 0; i < 32; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        b[i] = (uint8_t)((hi << 4) | lo);
    }
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = 0;
        for (int k = 0; k < 8; k++) v = (v << 8) | b[24 - 8 * limb + k];
        g_scalar[limb] = v;
    }
    return 1;
}

static void usage(const char *p) {
    fprintf(stderr,
            "usage: %s --scalar HEX64 [--threads N] [--limit N] [--all] [--no-progress]\n", p);
}

int main(int argc, char **argv) {
    const char *scalar_hex = NULL;
    long threads = sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t limit = 1ULL << 32;
    int show_progress = 1;
    if (threads < 1) threads = 1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--scalar") && i + 1 < argc) scalar_hex = argv[++i];
        else if (!strcmp(argv[i], "--threads") && i + 1 < argc) threads = strtol(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--all")) g_all = 1;
        else if (!strcmp(argv[i], "--no-progress")) show_progress = 0;
        else { usage(argv[0]); return 3; }
    }
    if (!scalar_hex || !parse_scalar(scalar_hex)) {
        usage(argv[0]);
        return 3;
    }
    if (threads < 1) threads = 1;
    if (limit < 1 || limit > (1ULL << 32)) limit = 1ULL << 32;
    make_rows();
    g_total = limit - 1;                       /* state 0 is not a running generator state; index 0 is skipped */
    pthread_t *tid = calloc((size_t)threads, sizeof(*tid));
    task_t *tasks = calloc((size_t)threads, sizeof(*tasks));
    uint64_t start = 1, span = (limit - 1 + (uint64_t)threads - 1) / (uint64_t)threads;
    for (long t = 0; t < threads; t++) {
        uint64_t s = start + (uint64_t)t * span;
        uint64_t e = s + span;
        if (e > limit) e = limit;
        tasks[t].start = s;
        tasks[t].end = e;
        if (s >= e) tasks[t].end = tasks[t].start = limit;
    }
    pthread_t mon;
    double t0 = now_sec();
    if (show_progress) pthread_create(&mon, NULL, progress, NULL);
    for (long t = 0; t < threads; t++) pthread_create(&tid[t], NULL, search_range, &tasks[t]);
    for (long t = 0; t < threads; t++) pthread_join(tid[t], NULL);
    atomic_store(&g_done, 1);
    if (show_progress) pthread_join(mon, NULL);
    double dt = now_sec() - t0;
    fprintf(stderr, "searched %llu states in %.2f s (%.0f Mstates/s), %d match(es)\n",
            (unsigned long long)atomic_load(&g_tested), dt,
            dt > 0 ? atomic_load(&g_tested) / dt / 1e6 : 0.0, g_matches);
    free(tasks);
    free(tid);
    return g_matches ? 0 : 2;
}
