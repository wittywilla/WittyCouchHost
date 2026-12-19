/*
 * Generates tests/fixtures/fec_vectors.bin for the Rust FEC codec tests.
 *
 * Reference: nanors, commit a9b1636f9c98dbfdd0daeaf6982ccd24d1c30f29 (MIT).
 * Build and run (from the directory holding the nanors checkout as $NANORS):
 *
 *   cc -O2 -std=c11 -I$NANORS -I$NANORS/deps/obl -o fec_vectors_gen \
 *      fec_vectors_gen.c $NANORS/rs.c $NANORS/deps/obl/oblas_common.c \
 *      $NANORS/deps/obl/oblas_lite.c
 *   ./fec_vectors_gen fec_vectors.bin
 *
 * File format (all integers little-endian):
 *   "FECV" u32 version(1) u32 case_count
 *   per case:
 *     u16 data_shards, u16 parity_shards, u32 block_size, u16 pattern_count
 *     data_shards * block_size bytes   original data shards
 *     parity_shards * block_size bytes parity produced by the C encoder
 *     per pattern: (data_shards + parity_shards) bytes, 1 = shard missing
 *       (every pattern is recoverable; the C decoder was run on it and the
 *        generator aborts unless it restored the original data exactly)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rs.h"

static uint64_t st = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void)
{
    st ^= st << 13;
    st ^= st >> 7;
    st ^= st << 17;
    return (uint32_t)(st >> 32);
}

static void w16(FILE *f, unsigned v) { fputc(v & 255, f); fputc((v >> 8) & 255, f); }
static void w32(FILE *f, unsigned v) { w16(f, v & 0xffff); w16(f, v >> 16); }

typedef struct { int ds, ps, bs; } cfg;

static const cfg cfgs[] = {
    {1, 1, 1},    {2, 1, 7},     {3, 2, 1},     {4, 1, 1392},  {4, 2, 1008},   {5, 3, 7},
    {8, 4, 1008}, {10, 3, 1392}, {16, 4, 1392}, {23, 7, 1392}, {50, 50, 64},   {100, 20, 32},
    {127, 128, 16}, {200, 55, 7}, {254, 1, 3},  {1, 254, 5},
};

#define MAXP 64

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    FILE *f = fopen(argv[1], "wb");
    if (!f)
        return 1;
    int ncfg = (int)(sizeof(cfgs) / sizeof(cfgs[0]));
    fwrite("FECV", 1, 4, f);
    w32(f, 1);
    w32(f, ncfg);
    for (int c = 0; c < ncfg; c++) {
        int ds = cfgs[c].ds, ps = cfgs[c].ps, bs = cfgs[c].bs, ts = ds + ps;
        reed_solomon *rs = reed_solomon_new(ds, ps);
        if (!rs) { fprintf(stderr, "new failed\n"); return 1; }
        uint8_t *buf = malloc((size_t)ts * bs), *work = malloc((size_t)ts * bs);
        uint8_t **sh = malloc(sizeof(*sh) * ts);
        for (int i = 0; i < ts; i++) sh[i] = buf + (size_t)i * bs;
        for (int i = 0; i < ds * bs; i++) buf[i] = (uint8_t)rnd();
        /* sprinkle zeros and ones, which take special paths in the codec */
        for (int i = 0; i < ds * bs; i += 5) buf[i] = (uint8_t)(rnd() & 1);
        if (reed_solomon_encode(rs, sh, ts, bs)) return 1;

        uint8_t pat[MAXP][255];
        int np = 0;
        int maxdrop = ps < ds ? ps : ds;
#define NEWPAT() (memset(pat[np], 0, ts), pat[np++])
        { uint8_t *p = NEWPAT(); p[0] = 1; }
        { uint8_t *p = NEWPAT(); p[ds - 1] = 1; }
        { uint8_t *p = NEWPAT(); p[ds] = 1; }                 /* parity only */
        { uint8_t *p = NEWPAT(); p[ts - 1] = 1; }
        { uint8_t *p = NEWPAT(); for (int i = 0; i < ps; i++) p[ds + i] = 1; } /* all parity */
        { uint8_t *p = NEWPAT(); for (int i = 0; i < maxdrop; i++) p[i] = 1; }
        { uint8_t *p = NEWPAT(); for (int i = 0; i < maxdrop; i++) p[ds - 1 - i] = 1; }
        { uint8_t *p = NEWPAT(); for (int i = 0; i < maxdrop; i++) p[(int)((long)i * ds / maxdrop)] = 1; }
        for (int r = 0; r < 12; r++) { /* random mixes, always recoverable */
            uint8_t *p = NEWPAT();
            int drops = 1 + (int)(rnd() % (unsigned)ps);
            for (int i = 0; i < drops; i++) p[rnd() % (unsigned)ts] = 1;
            int mdata = 0, apar = 0;
            for (int i = 0; i < ds; i++) mdata += p[i];
            for (int i = ds; i < ts; i++) apar += !p[i];
            if (mdata > apar) np--;
        }
        if (np > MAXP) return 1;

        /* verify with the C decoder */
        for (int k = 0; k < np; k++) {
            memcpy(work, buf, (size_t)ts * bs);
            uint8_t **w = malloc(sizeof(*w) * ts);
            for (int i = 0; i < ts; i++) {
                w[i] = work + (size_t)i * bs;
                if (pat[k][i]) memset(w[i], 0xA5, bs);
            }
            if (reed_solomon_decode(rs, w, pat[k], ts, bs)) { fprintf(stderr, "decode failed cfg %d pat %d\n", c, k); return 1; }
            if (memcmp(work, buf, (size_t)ds * bs)) { fprintf(stderr, "mismatch cfg %d pat %d\n", c, k); return 1; }
            free(w);
        }

        w16(f, ds); w16(f, ps); w32(f, bs); w16(f, np);
        fwrite(buf, 1, (size_t)ts * bs, f);
        for (int k = 0; k < np; k++) fwrite(pat[k], 1, ts, f);
        free(buf); free(work); free(sh);
        reed_solomon_release(rs);
    }
    fclose(f);
    return 0;
}
