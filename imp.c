/*
 * IMP 1.12 compatible archiver - reconstructed C89 source.
 *
 * Archive format and compression algorithms follow the IMP 1.12 Win32
 * command line archiver (Technelysium Pty Ltd).  This implementation is
 * written in portable C89 with a small Win32 compatibility layer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <direct.h>
#include <io.h>
#include <sys/stat.h>
#define PATHSEP '\\'
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define PATHSEP '/'
#endif

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef signed int s32;
typedef unsigned long ulong;

static void print_error_code(int code, const char *path, const char *arg);
static void archive_volume_path(const char *path, u32 volnum, char *out);

#define MAX_PATH_LEN 260
#define MAX_FILECOMMENT 78
#define IMP_HEADER_SIZE 42
#define IMP_DIR_ENTRY_SIZE 38
#define LOCAL_HEADER_SIZE 11
#define IMPDIRBLOCK 8192

#define IMP_SIG 0x0A504D49u

#define DFLAG_DIR 1
#define DFLAG_E8SHORT 2
#define DFLAG_E8LONG 4

#define HFLAG_MULTIVOL 1
#define HFLAG_LASTVOL 2
#define HFLAG_BLOWFISH 4

#define METHOD_STORE 0
#define METHOD_LZ77 1
#define METHOD_BWT 2
#define METHOD_LZ77_MM 3

#define NLLCODES 288
#define NDCODES 42
#define ND2CODES 14
#define ND3CODES 28
#define MIN_LZ_CODES (NLLCODES + NDCODES + ND2CODES)
#define LONGMATCHBITS 15
#define LONGMATCHMASK ((1u << LONGMATCHBITS) - 1u)
#define LONGMATCHCODE (NLLCODES - 2)
#define MMCODE (NLLCODES - 1)
#define LLTTBITS 9
#define DTTBITS 7
#define LLTTSIZE (1 << LLTTBITS)
#define DTTSIZE (1 << DTTBITS)
#define MAX_MM_CODES 1024

#define NCODES 258
#define WINDOW 50
#define BWTABLES 6
#define BWTTBITS 9
#define BWTTSIZE (1 << BWTTBITS)

#define MAX_NCODES NLLCODES
#define MAXCODELEN 16
#define NLENCODES (MAXCODELEN + 5)
#define ZRUN (MAXCODELEN + 1)
#define DZRUN (MAXCODELEN + 3)
#define HCTTBITS 6
#define HCTTSIZE (1 << HCTTBITS)

#define MAXOVERLAP 524288u

/* internal exit/error codes */
#define EIMP_NOT_IMP -2
#define EIMP_DAMAGED -3
#define EIMP_BAD_DIR -4
#define EIMP_EOF -5
#define EIMP_WRITE -6
#define EIMP_NOCIPHER -7
#define EIMP_NOMULTIVOL -8
#define EIMP_BAD_CRC -9
#define EIMP_OUTOFMEMORY -10

#define RET_USERERR 1
#define RET_OLDVERSION 2
#define RET_DAMAGED 3
#define RET_NOT_IMP 4
#define RET_OPENERR 5
#define RET_OUTOFMEMORY 6
#define RET_IO 7

/* ------------------------------------------------------------------ */
/* growable byte buffer                                               */
/* ------------------------------------------------------------------ */
typedef struct {
    u8 *data;
    size_t len;
    size_t cap;
} Buf;

static int buf_reserve(Buf *b, size_t need)
{
    size_t nc;
    u8 *p;
    if (need <= b->cap) return 1;
    nc = b->cap ? b->cap : 256;
    while (nc < need) {
        if (nc > ((size_t)-1) / 2) return 0;
        nc *= 2;
    }
    p = (u8 *)realloc(b->data, nc);
    if (!p) return 0;
    b->data = p;
    b->cap = nc;
    return 1;
}

static int buf_append(Buf *b, const void *src, size_t n)
{
    if (!buf_reserve(b, b->len + n)) return 0;
    if (n) memcpy(b->data + b->len, src, n);
    b->len += n;
    return 1;
}

static int buf_put(Buf *b, u8 v)
{
    if (!buf_reserve(b, b->len + 1)) return 0;
    b->data[b->len++] = v;
    return 1;
}

static void buf_free(Buf *b)
{
    if (b->data) free(b->data);
    b->data = NULL;
    b->len = b->cap = 0;
}

static u16 rd16(const u8 *p)
{
    return (u16)(p[0] | ((u16)p[1] << 8));
}

static u32 rd32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) |
           ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void wr16(u8 *p, u16 v)
{
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)((v >> 8) & 0xFF);
}

static void wr32(u8 *p, u32 v)
{
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)((v >> 8) & 0xFF);
    p[2] = (u8)((v >> 16) & 0xFF);
    p[3] = (u8)((v >> 24) & 0xFF);
}

/* ------------------------------------------------------------------ */
/* CRC-32 (standard zip polynomial)                                   */
/* ------------------------------------------------------------------ */
static u32 crc_table[256];
static int crc_table_ready = 0;

static void crc_init(void)
{
    int i, j;
    u32 c;
    if (crc_table_ready) return;
    for (i = 0; i < 256; i++) {
        c = (u32)i;
        for (j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
    crc_table_ready = 1;
}

static u32 crc_update_raw(u32 crc, const void *buf, size_t n)
{
    const u8 *p = (const u8 *)buf;
    while (n--)
        crc = crc_table[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    return crc;
}

static u32 crc32_buf(const void *buf, size_t n)
{
    crc_init();
    return ~crc_update_raw(0xFFFFFFFFu, buf, n);
}

static u16 crc16_buf(const void *buf, size_t n)
{
    return (u16)(crc32_buf(buf, n) & 0xFFFFu);
}

/* ------------------------------------------------------------------ */
/* bit reader / writer                                                */
/* ------------------------------------------------------------------ */
typedef struct {
    const u8 *buf;
    size_t len;
    size_t bitpos;
    int overrun;
} BR;

static void br_init(BR *br, const u8 *buf, size_t len, size_t bitpos)
{
    br->buf = buf;
    br->len = len;
    br->bitpos = bitpos;
    br->overrun = 0;
}

static u32 br_peek(BR *br, int n)
{
    u32 v = 0;
    int i;
    for (i = 0; i < n; i++) {
        size_t p = br->bitpos + (size_t)i;
        if ((p >> 3) >= br->len) {
            continue;
        }
        if ((br->buf[p >> 3] >> (p & 7)) & 1)
            v |= (1u << i);
    }
    return v;
}

static void br_skip(BR *br, int n)
{
    br->bitpos += (size_t)n;
    if (br->bitpos > br->len * 8 + 16) br->overrun = 1;
}

static u32 br_get(BR *br, int n)
{
    u32 v = br_peek(br, n);
    br_skip(br, n);
    return v;
}

typedef struct {
    u8 *buf;
    size_t bitpos;
    size_t cap;
} BitWriter;

static void bw_init(BitWriter *bw)
{
    bw->buf = NULL;
    bw->bitpos = 0;
    bw->cap = 0;
}

static void bw_free(BitWriter *bw)
{
    if (bw->buf) free(bw->buf);
    bw->buf = NULL;
    bw->bitpos = bw->cap = 0;
}

static int bw_ensure(BitWriter *bw, size_t bits)
{
    size_t need = (bits + 7) / 8;
    size_t nc;
    u8 *p;
    if (need <= bw->cap) return 1;
    nc = bw->cap ? bw->cap : 256;
    while (nc < need) nc *= 2;
    p = (u8 *)realloc(bw->buf, nc);
    if (!p) return 0;
    if (nc > bw->cap) memset(p + bw->cap, 0, nc - bw->cap);
    bw->buf = p;
    bw->cap = nc;
    return 1;
}

static int bw_put(BitWriter *bw, u32 v, int n)
{
    int i;
    if (n <= 0) return 1;
    if (!bw_ensure(bw, bw->bitpos + (size_t)n + 8)) return 0;
    /* zero any newly touched bytes */
    for (i = 0; i < n; i++) {
        size_t p = bw->bitpos++;
        if ((p & 7) == 0) bw->buf[p >> 3] = 0;
        if ((v >> i) & 1u)
            bw->buf[p >> 3] |= (u8)(1u << (p & 7));
    }
    return 1;
}

static int bw_put_byte(BitWriter *bw, u8 v)
{
    return bw_put(bw, (u32)v, 8);
}

static void bw_align(BitWriter *bw)
{
    if (bw->bitpos & 7) {
        size_t p = bw->bitpos >> 3;
        if (bw_ensure(bw, bw->bitpos + 8)) {
            bw->buf[p] &= (u8)((1u << (bw->bitpos & 7)) - 1u);
            bw->bitpos = (bw->bitpos + 7) & ~(size_t)7;
        }
    }
}

/* ================================================================== */
/* Huffman code utilities                                             */
/* ================================================================== */
static void make_codes(u32 *codes, const u8 *lens, int n)
{
    int count[MAXCODELEN + 2];
    int nextc[MAXCODELEN + 2];
    int i, j, l;
    u32 k;
    memset(count, 0, sizeof(count));
    for (i = 0; i < n; i++) {
        if (lens[i] <= MAXCODELEN) count[lens[i]]++;
    }
    count[0] = 0;
    k = 0;
    for (i = 1; i <= MAXCODELEN; i++) {
        k = (k + (u32)count[i - 1]) << 1;
        nextc[i] = (int)k;
    }
    for (i = 0; i < n; i++) {
        j = lens[i];
        if (j && j <= MAXCODELEN) {
            l = 0;
            k = (u32)nextc[j]++;
            for (; j > 0; j--) {
                l = (l << 1) | (int)(k & 1u);
                k >>= 1;
            }
            codes[i] = (u32)l;
        } else {
            codes[i] = 0;
        }
    }
}

/* Build unimp-compatible decode tables.  chain is [maxcodes][2]. */
static int make_decode_tables(int *ttable, int *chain, const u32 *codes,
                              const u8 *lens, int ttbits, int ncodes)
{
    int ttsize = 1 << ttbits;
    int hdndest, hdnode, i, base;
    u32 n, hcode;
    int k;
    for (i = 0; i < ncodes; i++) {
        chain[i * 2] = -MAX_NCODES;
        chain[i * 2 + 1] = -MAX_NCODES;
    }
    for (i = 0; i < ttsize; i++) ttable[i] = -MAX_NCODES;
    hdndest = 1;
    for (i = 0; i < ncodes; i++) {
        if (!lens[i]) continue;
        base = 1 << lens[i];
        n = codes[i];
        if (base <= ttsize) {
            while (n < (u32)ttsize) {
                ttable[n] = i;
                n += (u32)base;
            }
        } else {
            base = lens[i] - ttbits - 1;
            n &= (u32)(ttsize - 1);
            hcode = codes[i] >> ttbits;
            if (ttable[n] == -MAX_NCODES) {
                ttable[n] = -hdndest;
                hdnode = hdndest++;
            } else {
                hdnode = -ttable[n];
                while (chain[hdnode * 2 + (int)(hcode & 1u)] >= 0) {
                    hdnode = chain[hdnode * 2 + (int)(hcode & 1u)];
                    hcode >>= 1;
                    base--;
                }
            }
            while (base-- > 0) {
                if (hdndest == ncodes) return EIMP_DAMAGED;
                k = hdnode * 2 + (int)(hcode & 1u);
                chain[k] = hdndest;
                hdnode = hdndest++;
                hcode >>= 1;
            }
            k = hdnode * 2 + (int)(hcode & 1u);
            chain[k] = -i;
        }
    }
    return 0;
}

static void load_fixed_codes(u8 *hclens, u32 exsize)
{
    memset(hclens, 0, MIN_LZ_CODES + ND3CODES);
    memset(hclens, 8, 244);
    memset(hclens + 244, 9, 17);
    hclens[256] = 0;
    memset(hclens + 261, 10, 5);
    memset(hclens + 266, 11, NLLCODES - 266);
    if (exsize <= 8192) {
        memset(hclens + NLLCODES, 4, 4);
        memset(hclens + NLLCODES + 4, 5, 24);
        memset(hclens + NLLCODES + 28, 0, NDCODES - 28);
    } else {
        memset(hclens + NLLCODES, 5, 22);
        memset(hclens + NLLCODES + 22, 6, NDCODES - 22);
    }
    memset(hclens + NLLCODES + NDCODES, 4, ND2CODES);
    hclens[NLLCODES + NDCODES] = 3;
    hclens[NLLCODES + NDCODES + 1] = 3;
}

static int load_hcodes(BR *br, u8 *hclengths, int ncodes, int ntrees,
                       u32 exsize)
{
    int i, j, dzrpt, zrpt, len, code;
    u8 hlclens[NLENCODES];
    u8 *hcldest, *hclend, *hclrpt;
    u32 huffcodes[NLENCODES];
    int ttable[HCTTSIZE];
    int hdchain[NLENCODES * 2];

    if (!ntrees) {
        load_fixed_codes(hclengths, exsize);
        return 0;
    }
    memset(hlclens, 0, NLENCODES);
    i = 0;
    j = 1;
    while (i < NLENCODES) {
        code = (int)(br_get(br, 5) & 31u);
        if (code < 2) {
            i += j << code;
            j <<= 1;
        } else {
            if (code > MAXCODELEN + 1) return EIMP_DAMAGED;
            hlclens[i++] = (u8)(code - 1);
            j = 1;
        }
        if (br->overrun) return EIMP_DAMAGED;
    }
    make_codes(huffcodes, hlclens, NLENCODES);
    make_decode_tables(ttable, hdchain, huffcodes, hlclens, HCTTBITS,
                       NLENCODES);
    hcldest = hclengths;
    hclend = hclengths + ncodes * ntrees;
    hclrpt = hclengths + ncodes;
    len = 0;
    dzrpt = 1;
    zrpt = 1;
    while (hcldest < hclend) {
        u32 hcode;
        code = ttable[br_peek(br, HCTTBITS) & (HCTTSIZE - 1)];
        if (code < 0) {
            if (code == -MAX_NCODES) return EIMP_DAMAGED;
            hcode = br_peek(br, MAXCODELEN) >> HCTTBITS;
            code = -code;
            do {
                code = hdchain[code * 2 + (int)(hcode & 1u)];
                hcode >>= 1;
            } while (code > 0);
            if (code == -MAX_NCODES) return EIMP_DAMAGED;
            code = -code;
        }
        br_skip(br, hlclens[code]);
        if (br->overrun) return EIMP_DAMAGED;
        if (code >= DZRUN) {
            code = dzrpt << (code - DZRUN);
            while (code-- > 0 && hcldest < hclend) {
                if (hcldest >= hclrpt && hcldest[-ncodes])
                    len = hcldest[-ncodes];
                *hcldest++ = (u8)len;
            }
            dzrpt <<= 1;
            zrpt = 1;
        } else if (code >= ZRUN) {
            code = zrpt << (code - ZRUN);
            while (code-- > 0 && hcldest < hclend)
                *hcldest++ = 0;
            zrpt <<= 1;
            dzrpt = 1;
        } else {
            if (hcldest >= hclrpt && hcldest[-ncodes])
                len = code + hcldest[-ncodes];
            else
                len += code;
            if (len > MAXCODELEN) len -= MAXCODELEN + 1;
            *hcldest++ = (u8)len;
            dzrpt = 1;
            zrpt = 1;
        }
    }
    for (hcldest = hclengths; hcldest < hclend; hcldest++)
        if (*hcldest > MAXCODELEN) return EIMP_DAMAGED;
    return 0;
}

/* ================================================================== */
/* LZ77 decoder (IMP method 1 / 3)                                    */
/* ================================================================== */
static void reverse_mm_block(u8 *block, u32 bsize, const u32 *mmlist,
                             int mmptr)
{
    int m, d;
    u8 *src, *end;
    for (m = 0; m < mmptr; m++) {
        d = -(int)(mmlist[m] >> 24);
        if (!d) continue;
        src = block + (mmlist[m] & 0xFFFFFFu);
        end = block + bsize;
        if (m < mmptr - 1)
            end = block + (mmlist[m + 1] & 0xFFFFFFu);
        while (src < end) {
            *src = (u8)(*src + *(src + d));
            src++;
        }
    }
}

static void redo_mm_block(u8 *block, u32 blockstart, u32 overlap,
                          const u32 *mmlist, int mmptr)
{
    int m, d;
    u8 *start, *src, *end;
    if (overlap > blockstart) overlap = blockstart;
    start = block + (blockstart - overlap);
    for (m = mmptr - 1; m >= 0; m--) {
        d = -(int)(mmlist[m] >> 24);
        if (!d) continue;
        end = block + (mmlist[m] & 0xFFFFFFu);
        if (end < start) end = start;
        src = block + blockstart;
        if (m < mmptr - 1)
            src = block + (mmlist[m + 1] & 0xFFFFFFu);
        src--;
        while (src >= end) {
            *src = (u8)(*src - *(src + d));
            src--;
        }
        if (end <= start) break;
    }
}

/*
 * Expand one IMP LZ block.
 * output is the whole history buffer; decoding starts at output+start and
 * produces exsize bytes there.  Back references may reach into history.
 * br must point at the first stream bit (after the 5 extra header bits).
 */
static int expand_lz(BR *br, u8 *output, u32 start, u32 exsize, int mm,
                     u32 *mmlist, int *mmp_out)
{
    u32 huffcodes[MAX_NCODES];
    int llcode_table[LLTTSIZE];
    int distcode_table[3][DTTSIZE];
    int llcode_chain[NLLCODES * 2];
    int distcode_chain[3][NDCODES * 2];
    u32 dist_base[NDCODES - 6], dist_mask[NDCODES - 6];
    u8 dist_extra[NDCODES - 6];
    u8 len_base[NLLCODES - 268], len_mask[NLLCODES - 268];
    u8 len_extra[NLLCODES - 268];
    u32 num_dist_trees, dist_split, numcodes, numtrees;
    u32 dest, out_end;
    int i, j, treenum, code, last_code;
    u32 len, hcode, dist, last_dist, last_dist2;
    u8 *code_lengths = NULL;
    u8 *cur_lens;
    int trees_left, tree_index, ret = 0;
    int n_codes[3];
    int n_offsets[3];
    int mmp = 0;

    n_codes[0] = NDCODES;
    n_codes[1] = ND2CODES;
    n_codes[2] = ND3CODES;
    n_offsets[0] = NLLCODES;
    n_offsets[1] = NLLCODES + NDCODES;
    n_offsets[2] = NLLCODES + NDCODES + ND2CODES;

    if (mm) mmp = 0;

    num_dist_trees = br_get(br, 2) & 3u;
    br_skip(br, 0);
    if (!num_dist_trees) return EIMP_DAMAGED;
    dist_split = (num_dist_trees > 2);
    numcodes = (u32)(NLLCODES + NDCODES + ND2CODES);
    if (dist_split) numcodes += ND3CODES;
    numtrees = br_get(br, 6) & 63u;

    code_lengths = (u8 *)malloc(numcodes * (numtrees ? numtrees : 1) +
                                (numtrees ? 0 : ND3CODES + 16));
    if (!code_lengths) return EIMP_OUTOFMEMORY;
    i = load_hcodes(br, code_lengths, (int)numcodes, (int)numtrees,
                    start + exsize);
    if (i < 0) {
        free(code_lengths);
        return i;
    }

    /* build length and distance parameter tables like the original */
    memset(len_base, 0, sizeof(len_base));
    memset(len_extra, 0, sizeof(len_extra));
    memset(len_mask, 0, sizeof(len_mask));
    memset(dist_base, 0, sizeof(dist_base));
    memset(dist_mask, 0, sizeof(dist_mask));
    memset(dist_extra, 0, sizeof(dist_extra));

    i = 2; len = 11; code = 0;
    while (code < NLLCODES - 268) {
        j = code + 4;
        while (code < j && code < NLLCODES - 268) {
            len_base[code++] = (u8)len;
            len += (u32)i;
        }
        i <<= 1;
    }
    i = 1; code = 0;
    while (code < NLLCODES - 268) {
        j = code + 4;
        while (code < j && code < NLLCODES - 268) {
            len_extra[code++] = (u8)i;
        }
        i++;
    }
    code = 0; len = 1;
    while (code < NLLCODES - 268) {
        j = code + 4;
        while (code < j && code < NLLCODES - 268) {
            len_mask[code++] = (u8)len;
        }
        len = (len << 1) + 1;
    }
    hcode = 2; dist = 5; code = 0;
    while (code < NDCODES - 6) {
        dist_base[code] = dist; dist += hcode;
        dist_base[code + 1] = dist; dist += hcode;
        code += 2;
        hcode <<= 1;
    }
    i = 1; code = 0;
    while (code < NDCODES - 6) {
        dist_extra[code] = (u8)i;
        dist_extra[code + 1] = (u8)i;
        i++;
        code += 2;
    }
    code = 0; dist = 1;
    while (code < NDCODES - 6) {
        dist_mask[code] = dist;
        dist_mask[code + 1] = dist;
        dist = (dist << 1) + 1;
        code += 2;
    }

    dest = start;
    out_end = start + exsize;
    last_dist = 0;
    last_dist2 = 0;
    code = 256;
    trees_left = numtrees ? (int)numtrees : 1;
    tree_index = -1;
    cur_lens = code_lengths;

    while (dest < out_end) {
        if (code == 256) {
            u8 *tl;
            u8 *dl;
            int off;
            if (trees_left <= 0) break;
            trees_left--;
            tree_index++;
            tl = code_lengths + (size_t)tree_index * numcodes;
            cur_lens = tl;
            make_codes(huffcodes, tl, NLLCODES);
            make_decode_tables(llcode_table, llcode_chain, huffcodes, tl,
                               LLTTBITS, NLLCODES);
            off = NLLCODES;
            for (i = 0; i < (int)num_dist_trees; i++) {
                dl = tl + off;
                make_codes(huffcodes, dl, n_codes[i]);
                make_decode_tables(distcode_table[i],
                                   distcode_chain[i], huffcodes, dl,
                                   DTTBITS, n_codes[i]);
                off += n_codes[i];
            }
            code = 0;
        }

        /* decode literal/length symbol */
        code = llcode_table[br_peek(br, LLTTBITS) & (LLTTSIZE - 1)];
        if (code < 0) {
            if (code == -MAX_NCODES) break;
            hcode = br_peek(br, MAXCODELEN) >> LLTTBITS;
            code = -code;
            do {
                code = llcode_chain[code * 2 + (int)(hcode & 1u)];
                hcode >>= 1;
            } while (code > 0);
            if (code == -MAX_NCODES) break;
            code = -code;
        }
        br_skip(br, cur_lens[code]);
        last_code = code;

        if (code < 256) {
            output[dest++] = (u8)code;
        } else if (code > 256) {
            if (code < 266) {
                len = (u32)(code - 255);
            } else if (code < LONGMATCHCODE) {
                u32 v;
                int idx = code - 266;
                v = br_peek(br, 5);
                br_skip(br, len_extra[idx]);
                len = (v & len_mask[idx]) + len_base[idx];
            } else if (code == LONGMATCHCODE) {
                len = (br_peek(br, LONGMATCHBITS) & LONGMATCHMASK) + 259;
                br_skip(br, LONGMATCHBITS);
            } else {
                u32 l = br_peek(br, 3) & 7u;
                br_skip(br, 3);
                if (mmp < MAX_MM_CODES && mmlist) {
                    mmlist[mmp++] = (dest) | (l << 24);
                }
                code = last_code;
                continue;
            }
            treenum = (len == 2 ? 1 : 0) +
                      ((dist_split && len == 3) ? 2 : 0);
            code = distcode_table[treenum]
                                  [br_peek(br, DTTBITS) & (DTTSIZE - 1)];
            if (code < 0) {
                if (code == -MAX_NCODES) break;
                hcode = br_peek(br, MAXCODELEN) >> DTTBITS;
                code = -code;
                do {
                    code = distcode_chain[treenum]
                                         [code * 2 + (int)(hcode & 1u)];
                    hcode >>= 1;
                } while (code > 0);
                if (code == -MAX_NCODES) break;
                code = -code;
            }
            br_skip(br, cur_lens[code + n_offsets[treenum]]);
            if (code == 0) {
                dist = last_dist;
            } else if (code == 1) {
                dist = last_dist2;
                last_dist2 = last_dist;
                last_dist = dist;
            } else {
                if (code < 6) {
                    dist = (u32)(code - 1);
                } else {
                    u32 v;
                    int idx = code - 6;
                    v = br_peek(br, 18);
                    br_skip(br, dist_extra[idx]);
                    dist = (v & dist_mask[idx]) + dist_base[idx];
                    last_dist2 = last_dist;
                    last_dist = dist;
                }
            }
            if (dist <= dest) {
                while (len-- > 0 && dest < out_end) {
                    output[dest] = output[dest - dist];
                    dest++;
                }
            }
        }
    }

    if (mm && mmlist) {
        if (mmp > 0) reverse_mm_block(output, start + exsize, mmlist, mmp);
    }
    if (mmp_out) *mmp_out = mmp;
    free(code_lengths);
    return ret < 0 ? ret : (int)(dest - start);
}

/* ================================================================== */
/* BWT / MTF decoder (IMP method 2)                                   */
/* ================================================================== */
static int expand_bwt(BR *br, u8 *out, u32 exsize)
{
    u8 hclengths[BWTABLES][NCODES];
    u32 huffcodes[NCODES];
    int ttable[BWTABLES][BWTTSIZE];
    int hdchain[BWTABLES][NCODES * 2];
    u8 mtf[256], treemtf[BWTABLES];
    u32 links_count[257];
    u32 *links;
    u32 dest, output_end;
    int i, treenum, code, codes, numtrees;
    int rptbase, rpt, start;
    u32 hcode;
    u8 rc;
    u8 *outbuf;

    rc = (u8)(br_get(br, 8) & 0xFFu);
    numtrees = (int)(br_get(br, 3) & 7u);
    if (numtrees < 1) return EIMP_DAMAGED;
    for (treenum = 0; treenum < numtrees; treenum++) {
        i = load_hcodes(br, hclengths[treenum], NCODES, 1, 0);
        if (i < 0) return i;
        make_codes(huffcodes, hclengths[treenum], NCODES);
        make_decode_tables(ttable[treenum], hdchain[treenum], huffcodes,
                           hclengths[treenum], BWTTBITS, NCODES);
    }
    /* align to next byte boundary of the underlying file bit stream */
    if (br->bitpos & 7) br->bitpos = (br->bitpos + 7) & ~(size_t)7;

    outbuf = (u8 *)malloc((size_t)exsize + 2);
    if (!outbuf) return EIMP_OUTOFMEMORY;
    links = (u32 *)malloc(((size_t)exsize + 1) * sizeof(u32));
    if (!links) { free(outbuf); return EIMP_OUTOFMEMORY; }

    for (i = 0; i < 256; i++) mtf[i] = (u8)i;
    for (i = 0; i < BWTABLES; i++) treemtf[i] = (u8)i;
    memset(links_count, 0, sizeof(links_count));
    rptbase = 1;
    codes = WINDOW;
    dest = 0;
    output_end = (u32)exsize + 1;
    start = 0;
    treenum = 0;

    while (dest < output_end) {
        if (codes == WINDOW) {
            u32 hc = br_peek(br, numtrees);
            int c = 0;
            while (hc & 1u) { hc >>= 1; c++; }
            if (c >= numtrees) { free(links); free(outbuf); return EIMP_DAMAGED; }
            br_skip(br, c + 1);
            treenum = treemtf[c];
            if (c) {
                int k;
                for (k = c; k > 0; k--) treemtf[k] = treemtf[k - 1];
                treemtf[0] = (u8)treenum;
            }
            codes = 0;
            continue;
        }
        codes++;
        hcode = br_peek(br, BWTTBITS) & (BWTTSIZE - 1);
        code = ttable[treenum][hcode];
        if (code < 0) {
            if (code == -MAX_NCODES) { free(links); free(outbuf); return EIMP_DAMAGED; }
            hcode = br_peek(br, MAXCODELEN) >> BWTTBITS;
            code = -code;
            do {
                code = hdchain[treenum][code * 2 + (int)(hcode & 1u)];
                hcode >>= 1;
            } while (code > 0);
            if (code == -MAX_NCODES) { free(links); free(outbuf); return EIMP_DAMAGED; }
            code = -code;
        }
        br_skip(br, hclengths[treenum][code]);
        if (br->overrun) { free(links); free(outbuf); return EIMP_DAMAGED; }
        if (code < 2) {
            rpt = rptbase << code;
            if ((u32)rpt > output_end - dest) rpt = (int)(output_end - dest);
            i = mtf[0];
            links_count[i + 1] += (u32)rpt;
            while (rpt-- > 0) outbuf[dest++] = (u8)i;
            rptbase <<= 1;
        } else if (code < 257) {
            code--;
            i = mtf[code];
            outbuf[dest++] = (u8)i;
            for (; code; code--) mtf[code] = mtf[code - 1];
            mtf[0] = (u8)i;
            links_count[i + 1]++;
            rptbase = 1;
        } else {
            start = (int)dest;
            outbuf[dest++] = 0;
            rptbase = 1;
        }
    }

    links_count[0] = 1;
    for (i = 1; i < 256; i++) links_count[i] += links_count[i - 1];
    {
        u32 link;
        for (link = 0; link <= (u32)exsize; link++) {
            if ((int)link != start) {
                u8 ch = outbuf[link];
                links[link] = ((u32)ch << 24) | links_count[ch]++;
            } else {
                links[link] = 0;
            }
        }
        link = 0;
        for (i = (int)exsize - 1; i >= 0; i--) {
            link = links[link & 0xFFFFFFu];
            outbuf[i] = (u8)((link >> 24) + rc);
        }
    }
    if (out) memcpy(out, outbuf, exsize);
    free(links);
    free(outbuf);
    return 0;
}

/* ================================================================== */
/* E8 executable filter decoding (port of unimp e8ut_* for memory)    */
/* ================================================================== */
static void e8_decode_short(const u8 *src, u8 *dst, u32 n)
{
    u32 i = 0, k = 0;
    u32 end = (n >= 2) ? n - 2 : 0;
    while (i < end) {
        u8 c = src[i++];
        dst[k++] = c;
        if (c == 0xE8) {
            u32 u = (u32)src[i] | ((u32)src[i + 1] << 8);
            u = (u16)(u - (u16)i);
            dst[k++] = (u8)(u & 0xFF);
            dst[k++] = (u8)((u >> 8) & 0xFF);
            i += 2;
        }
    }
    while (i < n) dst[k++] = src[i++];
}

static void e8_decode_long(const u8 *src, u8 *dst, u32 n, u32 srcsize)
{
    u32 i = 0, k = 0;
    u32 end = (n >= 4) ? n - 4 : 0;
    while (i < end) {
        u8 c = src[i++];
        dst[k++] = c;
        if (c == 0xE8) {
            s32 val = (s32)rd32(src + i);
            s32 j = (s32)i;
            int b;
            if (val < 0 && val >= -j)
                val = (s32)srcsize - val - j - 1;
            else if ((u32)val < srcsize)
                val -= j;
            for (b = 0; b < 4; b++) {
                dst[k++] = (u8)((u32)val & 0xFF);
                val = (s32)((u32)val >> 8);
            }
            i += 4;
        }
    }
    while (i < n) dst[k++] = src[i++];
}

/* ================================================================== */
/* archive structures                                                 */
/* ================================================================== */
typedef struct {
    u8 ver_lo, ver_hi;
    u16 ver;
    u16 disk;
    u32 fpos;
    u16 attrib;
    u8 commlen;
    u8 flags;
    u32 unitpos;
    u32 esize;
    u32 crc;
    u16 extra;
    u16 namelen;
    u16 ctime, cdate;
    u16 mtime, mdate;
    u16 entcrc;
    char name[MAX_PATH_LEN];
    char comment[MAX_FILECOMMENT + 1];
} DirEntry;

typedef struct {
    u8 *data;
    size_t size;
    size_t exe_off;
    u8 hdr[IMP_HEADER_SIZE];
    u32 sig, diroffset, direntries, ecoffset, cmoffset, length, csize;
    u16 mvsig, disk, dirdisk, cmdisk, ecdisk, flags, crc;
    DirEntry *entries;
    u32 nentries;
    char archcomment[4096];
    int archcomment_len;
    int has_archcomment;
} Archive;

static void archive_free(Archive *ar)
{
    if (ar->entries) free(ar->entries);
    if (ar->data) free(ar->data);
    ar->entries = NULL;
    ar->data = NULL;
    ar->nentries = 0;
    ar->size = 0;
}

static int read_file_all(const char *path, Buf *out)
{
    FILE *f;
    long sz;
    u8 tmp[65536];
    size_t n;
    f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    if (sz < 0) { fclose(f); return 0; }
    fseek(f, 0, SEEK_SET);
    while ((n = fread(tmp, 1, sizeof(tmp), f)) > 0) {
        if (!buf_append(out, tmp, n)) { fclose(f); return 0; }
    }
    fclose(f);
    return 1;
}

/*
 * Decompress a single directory block at *pos into ds->buf.
 * Returns 0 on success.
 */
typedef struct {
    const Archive *ar;
    size_t pos;
    u8 *buf;
    size_t len;
    size_t at;
    int done;
} DirStream;

static int dir_stream_fill(DirStream *ds)
{
    const Archive *ar = ds->ar;
    size_t p = ds->pos;
    const u8 *b = ar->data;
    size_t sz = ar->size;
    u32 method, exsize, csize, lastbit;
    BR br;
    int r;

    ds->len = 0;
    ds->at = 0;
    if (p + 12 > sz) return EIMP_BAD_DIR;
    if (memcmp(b + p, "IMPDE\0", 6) != 0) return EIMP_BAD_DIR;
    br_init(&br, b, sz, (p + 6) * 8);
    method = br_get(&br, 4) & 15u;
    lastbit = br_get(&br, 1) & 1u;
    (void)lastbit;
    exsize = br_get(&br, 20) & 0xFFFFFu;
    csize = br_get(&br, 20) & 0xFFFFFu;
    if (method > METHOD_LZ77) return EIMP_BAD_DIR;
    if (exsize > IMPDIRBLOCK) return EIMP_BAD_DIR;
    if (p + 6 + (size_t)csize > sz) return EIMP_EOF;
    if (method == METHOD_LZ77) {
        br_skip(&br, 5);
        r = expand_lz(&br, ds->buf, 0, exsize, 0, NULL, NULL);
        if (r < 0) return r;
        ds->len = (size_t)r;
    } else {
        /* store directory payload begins after 6-byte header (byte aligned) */
        size_t dp = p + 12;
        if (dp + exsize > sz) return EIMP_EOF;
        memcpy(ds->buf, b + dp, exsize);
        ds->len = exsize;
    }
    ds->pos = p + 6 + (size_t)csize;
    return 0;
}

static int dir_stream_get(DirStream *ds, u8 *dst, size_t n)
{
    while (n > 0) {
        size_t avail = ds->len - ds->at;
        size_t take;
        if (avail == 0) {
            int r = dir_stream_fill(ds);
            if (r < 0) return r;
            avail = ds->len - ds->at;
            if (avail == 0) return EIMP_BAD_DIR;
        }
        take = (n < avail) ? n : avail;
        memcpy(dst, ds->buf + ds->at, take);
        ds->at += take;
        dst += take;
        n -= take;
    }
    return 0;
}

static int parse_archive(Archive *ar, const char *path, char *errmsg,
                         size_t errmsg_sz)
{
    Buf file;
    size_t exe_off = 0;
    u8 *b;
    size_t sz, i;
    u8 *dirraw = NULL;
    size_t dirraw_len = 0, dirraw_cap = 0;
    DirStream ds;
    u32 ent;
    int r;

    memset(ar, 0, sizeof(*ar));
    memset(&file, 0, sizeof(file));
    if (!read_file_all(path, &file)) {
        if (errmsg && errmsg_sz) strncpy(errmsg, "open", errmsg_sz - 1);
        return -100; /* cannot open */
    }
    b = file.data;
    sz = file.len;
    if (sz < IMP_HEADER_SIZE) {
        buf_free(&file);
        return EIMP_NOT_IMP;
    }
    if (rd32(b) != IMP_SIG) {
        /* scan first 32K for embedded IMP signature (SFX/exe prefix) */
        size_t lim = sz < 32768 ? sz : 32768;
        int found = 0;
        for (i = 0; i + 4 <= lim; i++) {
            if (b[i] == 0x49 && b[i + 1] == 0x4D &&
                b[i + 2] == 0x50 && b[i + 3] == 0x0A) {
                exe_off = i;
                found = 1;
                break;
            }
        }
        if (!found) {
            buf_free(&file);
            return EIMP_NOT_IMP;
        }
        if (exe_off + IMP_HEADER_SIZE > sz) {
            buf_free(&file);
            return EIMP_NOT_IMP;
        }
    }
    memcpy(ar->hdr, b + exe_off, IMP_HEADER_SIZE);
    if (rd32(ar->hdr) != IMP_SIG) {
        buf_free(&file);
        return EIMP_NOT_IMP;
    }
    /* validate header crc */
    {
        u8 hc[IMP_HEADER_SIZE];
        memcpy(hc, ar->hdr, IMP_HEADER_SIZE);
        hc[40] = hc[41] = 0;
        if (crc16_buf(hc, IMP_HEADER_SIZE) != rd16(ar->hdr + 40)) {
            buf_free(&file);
            return -1000; /* damaged */
        }
    }
    /* multi-volume archive: synthesize the logical single-file archive */
    {
        u16 hflags = rd16(ar->hdr + 38);
        if (hflags & HFLAG_MULTIVOL) {
            u32 lastdisk, hdiroff, hcsize, hcmoff, hecoff;
            Buf virt;
            size_t prev_sum = 0;
            u32 d;
            if (!(hflags & HFLAG_LASTVOL)) {
                buf_free(&file);
                return -201;
            }
            lastdisk = rd16(ar->hdr + 30);
            hdiroff = rd32(ar->hdr + 4);
            hcsize = rd32(ar->hdr + 24);
            hcmoff = rd32(ar->hdr + 16);
            hecoff = rd32(ar->hdr + 12);
            if (hdiroff < IMP_HEADER_SIZE ||
                exe_off + (size_t)hdiroff > sz ||
                lastdisk > 999u) {
                buf_free(&file);
                return -1000;
            }
            memset(&virt, 0, sizeof(virt));
            if (!buf_append(&virt, b + exe_off, IMP_HEADER_SIZE)) {
                buf_free(&virt); buf_free(&file); return EIMP_OUTOFMEMORY;
            }
            for (d = 0; d < lastdisk; d++) {
                char vp[MAX_PATH_LEN];
                Buf vb;
                memset(&vb, 0, sizeof(vb));
                archive_volume_path(path, d + 1u, vp);
                if (!read_file_all(vp, &vb) || vb.len < IMP_HEADER_SIZE ||
                    rd32(vb.data) != IMP_SIG) {
                    buf_free(&vb); buf_free(&virt); buf_free(&file);
                    return -202;
                }
                if (!buf_append(&virt, vb.data + IMP_HEADER_SIZE,
                                vb.len - IMP_HEADER_SIZE)) {
                    buf_free(&vb); buf_free(&virt); buf_free(&file);
                    return EIMP_OUTOFMEMORY;
                }
                prev_sum += vb.len - IMP_HEADER_SIZE;
                buf_free(&vb);
            }
            if (!buf_append(&virt, b + exe_off + IMP_HEADER_SIZE,
                            hdiroff - IMP_HEADER_SIZE) ||
                !buf_append(&virt, b + exe_off + hdiroff,
                            sz - exe_off - hdiroff)) {
                buf_free(&virt); buf_free(&file); return EIMP_OUTOFMEMORY;
            }
            /* update logical header offsets */
            wr32(virt.data + 4, (u32)(hdiroff + prev_sum));
            if (hcmoff) wr32(virt.data + 16, (u32)(hcmoff + prev_sum));
            if (hecoff) wr32(virt.data + 12, (u32)(hecoff + prev_sum));
            wr32(virt.data + 20, (u32)virt.len);
            wr16(virt.data + 40, 0);
            wr16(virt.data + 40, crc16_buf(virt.data, IMP_HEADER_SIZE));
            (void)hcsize;
            buf_free(&file);
            file = virt;
            b = file.data;
            sz = file.len;
            exe_off = 0;
            memcpy(ar->hdr, b, IMP_HEADER_SIZE);
        }
    }
    ar->data = b;
    ar->size = sz;
    ar->exe_off = exe_off;
    ar->sig = rd32(ar->hdr);
    ar->diroffset = rd32(ar->hdr + 4);
    ar->direntries = rd32(ar->hdr + 8);
    ar->ecoffset = rd32(ar->hdr + 12);
    ar->cmoffset = rd32(ar->hdr + 16);
    ar->length = rd32(ar->hdr + 20);
    ar->csize = rd32(ar->hdr + 24);
    ar->mvsig = rd16(ar->hdr + 28);
    ar->disk = rd16(ar->hdr + 30);
    ar->dirdisk = rd16(ar->hdr + 32);
    ar->cmdisk = rd16(ar->hdr + 34);
    ar->ecdisk = rd16(ar->hdr + 36);
    ar->flags = rd16(ar->hdr + 38);
    ar->crc = rd16(ar->hdr + 40);

    /* read archive comment if present */
    if (ar->cmoffset) {
        size_t cp = exe_off + ar->cmoffset;
        if (cp + 4 <= sz) {
            u16 clen = rd16(b + cp);
            u16 ccrc = rd16(b + cp + 2);
            if (clen > 4095) clen = 4095;
            if (cp + 4 + clen <= sz) {
                if (crc16_buf(b + cp + 4, clen) == ccrc) {
                    memcpy(ar->archcomment, b + cp + 4, clen);
                    ar->archcomment[clen] = 0;
                    ar->archcomment_len = clen;
                    ar->has_archcomment = 1;
                }
            }
        }
    }

    if (!ar->direntries) return 0;

    ds.ar = ar;
    ds.pos = exe_off + ar->diroffset;
    ds.buf = (u8 *)malloc(IMPDIRBLOCK + 16);
    if (!ds.buf) return EIMP_OUTOFMEMORY;
    ds.len = ds.at = 0;
    ds.done = 0;

    /* load/decode all directory blocks into a linear buffer */
    while (1) {
        int need_more = 0;
        if (dirraw_len < 38) need_more = 1;
        if (!need_more && ds.at >= ds.len) need_more = 1;
        if (!need_more && ds.at + 38 > ds.len && dirraw_len == 0) need_more = 1;
        if (!need_more) break;
        if (ds.at >= ds.len) {
            r = dir_stream_fill(&ds);
            if (r < 0) { free(ds.buf); buf_free(&file); return r; }
            /* append decoded block to dirraw */
            if (dirraw_len + ds.len > dirraw_cap) {
                size_t nc = dirraw_cap ? dirraw_cap * 2 : 16640;
                u8 *np;
                while (nc < dirraw_len + ds.len) nc *= 2;
                np = (u8 *)realloc(dirraw, nc);
                if (!np) { free(dirraw); free(ds.buf); buf_free(&file); return EIMP_OUTOFMEMORY; }
                dirraw = np; dirraw_cap = nc;
            }
            memcpy(dirraw + dirraw_len, ds.buf, ds.len);
            dirraw_len += ds.len;
            ds.at = ds.len;
            break; /* parse from dirraw, refill if needed later */
        }
        break;
    }
    free(ds.buf);

    /* Now parse entries, pulling more directory blocks as needed. */
    ar->entries = (DirEntry *)calloc(ar->direntries, sizeof(DirEntry));
    if (!ar->entries) { free(dirraw); buf_free(&file); return EIMP_OUTOFMEMORY; }

    /* We need sequential stream across blocks; keep raw buffer + refill */
    {
        size_t at = 0;
        size_t total = dirraw_len;
        size_t dpos = ds.pos;
        for (ent = 0; ent < ar->direntries; ent++) {
            u8 eh[IMP_DIR_ENTRY_SIZE];
            DirEntry *de = &ar->entries[ent];
            size_t need;
            u8 *src;
            while (total - at < IMP_DIR_ENTRY_SIZE) {
                u8 *np;
                DirStream ds2;
                ds2.ar = ar; ds2.pos = dpos;
                ds2.buf = (u8 *)malloc(IMPDIRBLOCK + 16);
                if (!ds2.buf) { free(dirraw); buf_free(&file); return EIMP_OUTOFMEMORY; }
                ds2.len = ds2.at = 0;
                r = dir_stream_fill(&ds2);
                if (r < 0) { free(ds2.buf); free(dirraw); buf_free(&file); return r; }
                dpos = ds2.pos;
                if (dirraw_len + ds2.len > dirraw_cap) {
                    size_t nc = dirraw_cap ? dirraw_cap * 2 : 16640;
                    while (nc < dirraw_len + ds2.len) nc *= 2;
                    np = (u8 *)realloc(dirraw, nc);
                    if (!np) { free(ds2.buf); free(dirraw); buf_free(&file); return EIMP_OUTOFMEMORY; }
                    dirraw = np; dirraw_cap = nc;
                }
                memcpy(dirraw + dirraw_len, ds2.buf, ds2.len);
                total = dirraw_len + ds2.len;
                dirraw_len = total;
                free(ds2.buf);
            }
            memcpy(eh, dirraw + at, IMP_DIR_ENTRY_SIZE);
            at += IMP_DIR_ENTRY_SIZE;
            de->ver = rd16(eh);
            de->ver_lo = (u8)(de->ver & 0xFF);
            de->ver_hi = (u8)(de->ver >> 8);
            de->disk = rd16(eh + 2);
            de->fpos = rd32(eh + 4);
            de->attrib = rd16(eh + 8);
            de->commlen = eh[10];
            de->flags = eh[11];
            de->unitpos = rd32(eh + 12);
            de->esize = rd32(eh + 16);
            de->crc = rd32(eh + 20);
            de->extra = rd16(eh + 24);
            de->namelen = rd16(eh + 26);
            de->ctime = rd16(eh + 28);
            de->cdate = rd16(eh + 30);
            de->mtime = rd16(eh + 32);
            de->mdate = rd16(eh + 34);
            de->entcrc = rd16(eh + 36);
            if ((de->ver & 0xFFFu) > 0x10Au) {
                free(dirraw); buf_free(&file);
                return -33;
            }
            need = (size_t)de->namelen + de->commlen + de->extra;
            while (total - at < need) {
                u8 *np;
                DirStream ds2;
                ds2.ar = ar; ds2.pos = dpos;
                ds2.buf = (u8 *)malloc(IMPDIRBLOCK + 16);
                if (!ds2.buf) { free(dirraw); buf_free(&file); return EIMP_OUTOFMEMORY; }
                ds2.len = ds2.at = 0;
                r = dir_stream_fill(&ds2);
                if (r < 0) { free(ds2.buf); free(dirraw); buf_free(&file); return r; }
                dpos = ds2.pos;
                if (dirraw_len + ds2.len > dirraw_cap) {
                    size_t nc = dirraw_cap ? dirraw_cap * 2 : 16640;
                    while (nc < dirraw_len + ds2.len) nc *= 2;
                    np = (u8 *)realloc(dirraw, nc);
                    if (!np) { free(ds2.buf); free(dirraw); buf_free(&file); return EIMP_OUTOFMEMORY; }
                    dirraw = np; dirraw_cap = nc;
                }
                memcpy(dirraw + dirraw_len, ds2.buf, ds2.len);
                total = dirraw_len + ds2.len;
                dirraw_len = total;
                free(ds2.buf);
            }
            src = dirraw + at;
            /* verify entry crc */
            {
                u8 tmp[IMP_DIR_ENTRY_SIZE];
                u32 crc;
                u16 stored = de->entcrc;
                memcpy(tmp, eh, IMP_DIR_ENTRY_SIZE);
                tmp[36] = tmp[37] = 0;
                crc = crc_update_raw(0xFFFFFFFFu, tmp, IMP_DIR_ENTRY_SIZE);
                crc = crc_update_raw(crc, src, need);
                if ((u16)~crc != stored) {
                    free(dirraw); buf_free(&file);
                    return EIMP_BAD_DIR;
                }
            }
            de->namelen = de->namelen;
            de->name[0] = 0;
            {
                size_t nl = de->namelen;
                if (nl >= sizeof(de->name)) nl = sizeof(de->name) - 1;
                memcpy(de->name, src, nl);
                de->name[nl] = 0;
            }
            de->comment[0] = 0;
            if (de->commlen) {
                size_t cl = de->commlen;
                if (cl > MAX_FILECOMMENT) cl = MAX_FILECOMMENT;
                memcpy(de->comment, src + de->namelen, cl);
                de->comment[cl] = 0;
            }
            at += need;
        }
        free(dirraw);
    }
    ar->nentries = ar->direntries;
    return 0;
}

/* ================================================================== */
/* Entry decompression into a memory buffer                           */
/* ================================================================== */
typedef struct {
    u32 method;
    u32 last;
    u32 bsize;
    u32 csize;
} BlockHeader;

static int read_block_header(const Archive *ar, size_t pos, BlockHeader *bh)
{
    BR br;
    if (pos + 6 > ar->size) return EIMP_EOF;
    br_init(&br, ar->data, ar->size, pos * 8);
    bh->method = br_get(&br, 4) & 15u;
    bh->last = br_get(&br, 1) & 1u;
    bh->bsize = br_get(&br, 20) & 0xFFFFFu;
    bh->csize = br_get(&br, 20) & 0xFFFFFu;
    if (bh->method > METHOD_LZ77_MM) return EIMP_DAMAGED;
    if (bh->csize < 6) return EIMP_DAMAGED;
    if (pos + bh->csize > ar->size) return EIMP_EOF;
    return 0;
}

static int decode_entry_data(const Archive *ar, const DirEntry *de,
                             u8 **out_data, u32 *out_size)
{
    Buf unit;
    u8 *blkbuf = NULL;
    size_t blkcap = 0;
    u32 blockstart = 0, prev_end = 0;
    u32 *mmlist = NULL;
    int mmptr = 0;
    int prev = 0;
    size_t block_pos;
    BlockHeader bh;
    int r = 0;
    u8 *data = NULL;
    u32 nm, dataoff;

    *out_data = NULL;
    *out_size = 0;
    if (!de->esize) return 0;
    memset(&unit, 0, sizeof(unit));
    mmlist = (u32 *)malloc(MAX_MM_CODES * sizeof(u32));
    if (!mmlist) return EIMP_OUTOFMEMORY;

    block_pos = ar->exe_off + (size_t)de->fpos + 6; /* skip IMPLH tag */
    for (;;) {
        r = read_block_header(ar, block_pos, &bh);
        if (r < 0) break;
        if (bh.method == METHOD_LZ77 || bh.method == METHOD_LZ77_MM) {
            BR br;
            u32 overlap = 0;
            int level, ovlevel;
            u8 *dst;
            br_init(&br, ar->data, ar->size, block_pos * 8);
            br_skip(&br, 45);
            if (prev) {
                level = (int)(br_get(&br, 2) & 3u);
                ovlevel = (int)(br_get(&br, 3) & 7u);
                if (level > 2) { r = EIMP_DAMAGED; break; }
                {
                    static const u32 ov_normal[8] =
                        {32768u,65536u,73728u,98304u,122880u,147456u,172032u,196608u};
                    static const u32 ov_best[8] =
                        {32768u,131072u,196608u,262144u,327680u,393216u,458752u,524288u};
                    overlap = (level == 2 ? ov_best : ov_normal)[ovlevel];
                }
                if (mmptr > 0)
                    redo_mm_block(blkbuf, prev_end, overlap, mmlist, mmptr);
                if (prev_end > overlap) {
                    memmove(blkbuf, blkbuf + prev_end - overlap, overlap);
                    blockstart = overlap;
                } else {
                    blockstart = prev_end;
                }
            } else {
                br_skip(&br, 5);
                blockstart = 0;
            }
            if (blkcap < (size_t)blockstart + bh.bsize + 512) {
                size_t nc = (size_t)blockstart + bh.bsize + 512 + 65536;
                u8 *np = (u8 *)realloc(blkbuf, nc);
                if (!np) { r = EIMP_OUTOFMEMORY; break; }
                blkbuf = np; blkcap = nc;
            }
            mmptr = 0;
            r = expand_lz(&br, blkbuf, blockstart, bh.bsize, 1,
                          mmlist, &mmptr);
            if (r < 0) break;
            bh.bsize = (u32)r;
            dst = blkbuf + blockstart;
            if (!buf_append(&unit, dst, bh.bsize)) { r = EIMP_OUTOFMEMORY; break; }
            prev_end = blockstart + bh.bsize;
            prev = 1;
        } else if (bh.method == METHOD_BWT) {
            BR br;
            u8 *dst;
            br_init(&br, ar->data, ar->size, block_pos * 8);
            br_skip(&br, 45);
            if (blkcap < (size_t)prev_end + bh.bsize + 512) {
                size_t nc = (size_t)prev_end + bh.bsize + 512 + 65536;
                u8 *np = (u8 *)realloc(blkbuf, nc);
                if (!np) { r = EIMP_OUTOFMEMORY; break; }
                blkbuf = np; blkcap = nc;
            }
            blockstart = prev_end;
            mmptr = 0;
            dst = blkbuf + blockstart;
            r = expand_bwt(&br, dst, bh.bsize);
            if (r < 0) break;
            if (!buf_append(&unit, dst, bh.bsize)) { r = EIMP_OUTOFMEMORY; break; }
            prev_end = blockstart + bh.bsize;
            prev = 1;
        } else {
            /* store */
            u8 *dst;
            if (blkcap < (size_t)prev_end + bh.bsize + 512) {
                size_t nc = (size_t)prev_end + bh.bsize + 512 + 65536;
                u8 *np = (u8 *)realloc(blkbuf, nc);
                if (!np) { r = EIMP_OUTOFMEMORY; break; }
                blkbuf = np; blkcap = nc;
            }
            blockstart = prev_end;
            mmptr = 0;
            dst = blkbuf + blockstart;
            if (block_pos + 6 + bh.bsize > ar->size) { r = EIMP_EOF; break; }
            memcpy(dst, ar->data + block_pos + 6, bh.bsize);
            if (!buf_append(&unit, dst, bh.bsize)) { r = EIMP_OUTOFMEMORY; break; }
            prev_end = blockstart + bh.bsize;
            prev = 1;
        }
        block_pos += bh.csize;
        if (bh.last) break;
    }
    free(blkbuf);
    free(mmlist);
    if (r < 0) { buf_free(&unit); return r; }

    /* locate file payload inside decoded unit via local header */
    if ((size_t)de->unitpos + LOCAL_HEADER_SIZE > unit.len) {
        size_t need = (size_t)de->unitpos + LOCAL_HEADER_SIZE;
        if (buf_reserve(&unit, need)) {
            memset(unit.data + unit.len, 0, need - unit.len);
            unit.len = need;
        } else {
            buf_free(&unit);
            return EIMP_OUTOFMEMORY;
        }
    }
    nm = rd16(unit.data + de->unitpos + 4);
    dataoff = de->unitpos + LOCAL_HEADER_SIZE + nm;
    if ((size_t)dataoff + de->esize > unit.len) {
        size_t need = (size_t)dataoff + de->esize;
        if (buf_reserve(&unit, need)) {
            memset(unit.data + unit.len, 0, need - unit.len);
            unit.len = need;
        } else {
            buf_free(&unit);
            return EIMP_OUTOFMEMORY;
        }
    }
    data = (u8 *)malloc(de->esize ? de->esize : 1);
    if (!data) { buf_free(&unit); return EIMP_OUTOFMEMORY; }
    if (de->flags & DFLAG_E8SHORT)
        e8_decode_short(unit.data + dataoff, data, de->esize);
    else if (de->flags & DFLAG_E8LONG)
        e8_decode_long(unit.data + dataoff, data, de->esize, de->esize);
    else
        memcpy(data, unit.data + dataoff, de->esize);
    buf_free(&unit);
    *out_data = data;
    *out_size = de->esize;
    return 0;
}

/* ================================================================== */
/* Compression: LZ77 (method 1/3) using the fixed Huffman tables      */
/* ================================================================== */
static u8 lz_lit_lens[NLLCODES];
static u32 lz_lit_codes[NLLCODES];
static u8 lz_d0short_lens[NDCODES], lz_d0long_lens[NDCODES];
static u32 lz_d0short_codes[NDCODES], lz_d0long_codes[NDCODES];
static u8 lz_d1_lens[ND2CODES];
static u32 lz_d1_codes[ND2CODES];
static u8 lz_len_base_e[NLLCODES - 268], lz_len_mask_e[NLLCODES - 268];
static u8 lz_len_extra_e[NLLCODES - 268];
static u32 lz_dist_base_e[NDCODES - 6], lz_dist_mask_e[NDCODES - 6];
static u8 lz_dist_extra_e[NDCODES - 6];
static int lz_tables_ready = 0;

static void lz_init_tables(void)
{
    u8 tmp[MIN_LZ_CODES + ND3CODES];
    int i, j, code;
    u32 len, hcode, dist;

    if (lz_tables_ready) return;
    memset(tmp, 0, sizeof(tmp));
    load_fixed_codes(tmp, 1);
    memcpy(lz_lit_lens, tmp, NLLCODES);
    make_codes(lz_lit_codes, lz_lit_lens, NLLCODES);
    memcpy(lz_d0short_lens, tmp + NLLCODES, NDCODES);
    make_codes(lz_d0short_codes, lz_d0short_lens, NDCODES);

    memset(tmp, 0, sizeof(tmp));
    load_fixed_codes(tmp, 100000);
    memcpy(lz_d0long_lens, tmp + NLLCODES, NDCODES);
    make_codes(lz_d0long_codes, lz_d0long_lens, NDCODES);

    memcpy(lz_d1_lens, tmp + NLLCODES + NDCODES, ND2CODES);
    make_codes(lz_d1_codes, lz_d1_lens, ND2CODES);

    i = 2; len = 11; code = 0;
    while (code < NLLCODES - 268) {
        j = code + 4;
        while (code < j && code < NLLCODES - 268) {
            lz_len_base_e[code++] = (u8)len;
            len += (u32)i;
        }
        i <<= 1;
    }
    i = 1; code = 0;
    while (code < NLLCODES - 268) {
        j = code + 4;
        while (code < j && code < NLLCODES - 268)
            lz_len_extra_e[code++] = (u8)i;
        i++;
    }
    code = 0; len = 1;
    while (code < NLLCODES - 268) {
        j = code + 4;
        while (code < j && code < NLLCODES - 268)
            lz_len_mask_e[code++] = (u8)len;
        len = (len << 1) + 1;
    }
    hcode = 2; dist = 5; code = 0;
    while (code < NDCODES - 6) {
        lz_dist_base_e[code] = dist; dist += hcode;
        lz_dist_base_e[code + 1] = dist; dist += hcode;
        code += 2;
        hcode <<= 1;
    }
    i = 1; code = 0;
    while (code < NDCODES - 6) {
        lz_dist_extra_e[code] = (u8)i;
        lz_dist_extra_e[code + 1] = (u8)i;
        i++; code += 2;
    }
    code = 0; dist = 1;
    while (code < NDCODES - 6) {
        lz_dist_mask_e[code] = dist;
        lz_dist_mask_e[code + 1] = dist;
        dist = (dist << 1) + 1;
        code += 2;
    }
    lz_tables_ready = 1;
}

static int lz_encode_payload(BitWriter *bw, const u8 *data, u32 n,
                             int level)
{
    int use_long = (n > 8192);
    const u8 *d0lens = use_long ? lz_d0long_lens : lz_d0short_lens;
    const u32 *d0codes = use_long ? lz_d0long_codes : lz_d0short_codes;
    int d0max = use_long ? 41 : 27;
    int *head = NULL;
    int *prev = NULL;
    u32 i;
    u32 last_dist = 0, last_dist2 = 0;
    int chain_limit = 32;
    int r = 0;

    lz_init_tables();
    if (level <= 0) chain_limit = 8;
    else if (level == 1) chain_limit = 32;
    else if (level == 2) chain_limit = 64;
    else chain_limit = 128;

    head = (int *)malloc(65536 * sizeof(int));
    prev = (int *)malloc((size_t)(n ? n : 1) * sizeof(int));
    if (!head || !prev) { free(head); free(prev); return 0; }
    for (i = 0; i < 65536; i++) head[i] = -1;

    /* stream header byte: num_dist_trees=2, numtrees=0 */
    if (!bw_put(bw, 2, 2) || !bw_put(bw, 0, 6)) { r = 0; goto done; }
    if (!bw_put(bw, 0, 0)) { r = 0; goto done; }

    i = 0;
    while (i < n) {
        u32 best_len = 0, best_dist = 0;
        if (i + 2 < n) {
            u32 h = (((u32)data[i] << 16) ^ ((u32)data[i + 1] << 8) ^
                     (u32)data[i + 2]) & 0xFFFFu;
            int cand = head[h];
            int tries = 0;
            u32 maxdist = use_long ? 1048575u : 8192u;
            while (cand >= 0 && tries < chain_limit) {
                u32 dist = i - (u32)cand;
                if (dist > maxdist) break;
                if (data[cand] == data[i]) {
                    u32 l = 0;
                    u32 maxl = n - i;
                    if (maxl > 33026u) maxl = 33026u;
                    while (l < maxl && data[cand + l] == data[i + l]) l++;
                    if (l >= 2 && (l >= 3 || dist <= 56)) {
                        if (l > best_len) {
                            best_len = l;
                            best_dist = dist;
                            if (best_len >= 258) break;
                        }
                    }
                }
                cand = prev[cand];
                tries++;
            }
        }
        if (best_len >= 2 && (best_len >= 3 || best_dist <= 56)) {
            u32 len = best_len, dist = best_dist;
            u32 code;
            if (len == 2) code = 257;
            else if (len <= 10) code = 255 + len;
            else if (len <= 258) {
                int idx;
                for (idx = 0; idx < NLLCODES - 268; idx++) {
                    if (len >= lz_len_base_e[idx] &&
                        len <= (u32)lz_len_base_e[idx] + lz_len_mask_e[idx])
                        break;
                }
                if (idx >= NLLCODES - 268) idx = NLLCODES - 268 - 1;
                code = 266 + (u32)idx;
                if (!bw_put(bw, lz_lit_codes[code], lz_lit_lens[code])) goto done;
                if (!bw_put(bw, len - lz_len_base_e[idx],
                            lz_len_extra_e[idx])) goto done;
                goto emit_dist;
            } else {
                code = LONGMATCHCODE;
                if (!bw_put(bw, lz_lit_codes[code], lz_lit_lens[code])) goto done;
                if (!bw_put(bw, len - 259, LONGMATCHBITS)) goto done;
                goto emit_dist;
            }
            if (!bw_put(bw, lz_lit_codes[code], lz_lit_lens[code])) goto done;
emit_dist:
            {
                u32 dcode;
                const u8 *dlens = (len == 2) ? lz_d1_lens : d0lens;
                const u32 *dcodes = (len == 2) ? lz_d1_codes : d0codes;
                int dmax = (len == 2) ? 13 : d0max;
                if (dist == last_dist) {
                    dcode = 0;
                } else if (dist == last_dist2) {
                    u32 tmpd = last_dist2;
                    last_dist2 = last_dist;
                    last_dist = tmpd;
                    dcode = 1;
                } else if (dist <= 4) {
                    dcode = dist + 1;
                } else {
                    int idx;
                    for (idx = 0; idx < NDCODES - 6; idx++) {
                        if (dist >= lz_dist_base_e[idx] &&
                            dist <= lz_dist_base_e[idx] + lz_dist_mask_e[idx])
                            break;
                    }
                    if (idx >= NDCODES - 6) idx = NDCODES - 7;
                    dcode = 6 + (u32)idx;
                    if ((int)dcode > dmax) {
                        /* should not happen with our match filter */
                        dcode = dmax;
                    }
                    if (!bw_put(bw, dcodes[dcode], dlens[dcode])) goto done;
                    if (dcode >= 6) {
                        idx = (int)dcode - 6;
                        if (!bw_put(bw, dist - lz_dist_base_e[idx],
                                    lz_dist_extra_e[idx])) goto done;
                        last_dist2 = last_dist;
                        last_dist = dist;
                    }
                    goto after_dist;
                }
                if (!bw_put(bw, dcodes[dcode], dlens[dcode])) goto done;
            }
after_dist:
            {
                u32 k;
                for (k = 0; k < len; k++) {
                    if (i + k + 2 < n) {
                        u32 h = (((u32)data[i + k] << 16) ^
                                 ((u32)data[i + k + 1] << 8) ^
                                 (u32)data[i + k + 2]) & 0xFFFFu;
                        prev[i + k] = head[h];
                        head[h] = (int)(i + k);
                    }
                }
            }
            i += len;
        } else {
            if (!bw_put(bw, lz_lit_codes[data[i]], lz_lit_lens[data[i]])) goto done;
            if (i + 2 < n) {
                u32 h = (((u32)data[i] << 16) ^ ((u32)data[i + 1] << 8) ^
                         (u32)data[i + 2]) & 0xFFFFu;
                prev[i] = head[h];
                head[h] = (int)i;
            }
            i++;
        }
    }
    r = 1;
done:
    free(head);
    free(prev);
    return r;
}

/* patch bits in a byte buffer, LSB-first within each byte */
static void bit_patch(u8 *buf, size_t bitpos, int n, u32 val)
{
    int i;
    for (i = 0; i < n; i++) {
        size_t p = bitpos + (size_t)i;
        if ((val >> i) & 1u)
            buf[p >> 3] |= (u8)(1u << (p & 7));
        else
            buf[p >> 3] &= (u8)~(1u << (p & 7));
    }
}

/* ================================================================== */
/* BWT / MTF encoder                                                  */
/* ================================================================== */
static int bwt_make_sa(const u8 *in, u32 n, int *p_out)
{
    /* Build sorted rotations of T = in[0..n-1]+1 followed by sentinel 0 */
    u32 m = n + 1;
    int *p, *c, *pn, *cn;
    u32 *cnt;
    u32 i, len, classes;

    p = (int *)malloc((size_t)m * sizeof(int));
    c = (int *)malloc((size_t)m * sizeof(int));
    pn = (int *)malloc((size_t)m * sizeof(int));
    cn = (int *)malloc((size_t)m * sizeof(int));
    cnt = (u32 *)malloc((size_t)(m > 257 ? m : 257) * sizeof(u32));
    if (!p || !c || !pn || !cn || !cnt) {
        free(p); free(c); free(pn); free(cn); free(cnt);
        return 0;
    }
    memset(cnt, 0, (size_t)(m > 257 ? m : 257) * sizeof(u32));
    for (i = 0; i < m; i++) {
        u32 ch = (i < n) ? ((u32)in[i] + 1u) : 0u;
        cnt[ch]++;
    }
    for (i = 1; i <= 256; i++) cnt[i] += cnt[i - 1];
    for (i = m; i > 0; i--) {
        u32 ch = ((i - 1) < n) ? ((u32)in[i - 1] + 1u) : 0u;
        p[--cnt[ch]] = (int)(i - 1);
    }
    c[p[0]] = 0;
    classes = 1;
    for (i = 1; i < m; i++) {
        u32 prevch = ((u32)p[i - 1] < n) ? ((u32)in[p[i - 1]] + 1u) : 0u;
        u32 curch = ((u32)p[i] < n) ? ((u32)in[p[i]] + 1u) : 0u;
        if (curch != prevch) classes++;
        c[p[i]] = (int)(classes - 1);
    }
    for (len = 1; len < m; len <<= 1) {
        for (i = 0; i < m; i++) {
            int v = p[i] - (int)len;
            if (v < 0) v += (int)m;
            pn[i] = v;
        }
        memset(cnt, 0, (size_t)classes * sizeof(u32));
        for (i = 0; i < m; i++) cnt[c[pn[i]]]++;
        for (i = 1; i < classes; i++) cnt[i] += cnt[i - 1];
        for (i = m; i > 0; i--)
            p[--cnt[c[pn[i - 1]]]] = pn[i - 1];
        cn[p[0]] = 0;
        classes = 1;
        for (i = 1; i < m; i++) {
            int cur1 = c[p[i]], cur2 = c[(p[i] + (int)len) % (int)m];
            int prv1 = c[p[i - 1]], prv2 = c[(p[i - 1] + (int)len) % (int)m];
            if (cur1 != prv1 || cur2 != prv2) classes++;
            cn[p[i]] = (int)(classes - 1);
        }
        {
            int *tmp = c; c = cn; cn = tmp;
        }
        if (classes == m) break;
    }
    memcpy(p_out, p, (size_t)m * sizeof(int));
    free(p); free(c); free(pn); free(cn); free(cnt);
    return 1;
}

static int bw_emit_sym(BitWriter *bw, const u32 *codes, const u8 *lens,
                       int *group_count, int sym)
{
    if (*group_count >= WINDOW) {
        if (!bw_put(bw, 0, 1)) return 0; /* one tree, selector 0 */
        *group_count = 0;
    }
    if (!bw_put(bw, codes[sym], lens[sym])) return 0;
    (*group_count)++;
    return 1;
}

static int bwt_encode_into(BitWriter *bw, const u8 *in, u32 n)
{
    int *sa = NULL;
    u8 *A = NULL;
    u32 m = n + 1;
    u32 i, row, start_row = 0, pos = 0;
    u8 mtf[256];
    u8 lens[258], hlclens[21];
    u32 codes[258], hcode[21];
    int group_count;
    int ok = 0;
    u8 rc = 0;

    sa = (int *)malloc((size_t)m * sizeof(int));
    A = (u8 *)malloc((size_t)m);
    if (!sa || !A) goto done;
    if (!bwt_make_sa(in, n, sa)) goto done;
    for (row = 0; row < m; row++) {
        u32 j = (u32)sa[row];
        if (j == 0) {
            start_row = row;
            A[row] = 0;
        } else {
            A[row] = in[j - 1];
        }
    }

    /* choose fixed complete code lengths: 254 x 8, 4 x 9 */
    for (i = 0; i < 258; i++) lens[i] = (u8)(i < 254 ? 8 : 9);
    make_codes(codes, lens, 258);
    for (i = 0; i < 21; i++) hlclens[i] = 5;
    make_codes(hcode, hlclens, 21);

    /* tree header */
    if (!bw_put(bw, rc, 8)) goto done;
    if (!bw_put(bw, 1, 3)) goto done; /* one tree */
    for (i = 0; i < 21; i++) {
        if (!bw_put(bw, 6, 5)) goto done; /* hlclens[i]+1 = 6 */
    }
    {
        int prev = 0;
        for (i = 0; i < 258; i++) {
            int want = lens[i];
            int delta = (want - prev) % 17;
            if (delta < 0) delta += 17;
            if (!bw_put(bw, hcode[delta], 5)) goto done;
            prev = want;
        }
    }
    /* align to next absolute byte boundary (matches decoder) */
    while (bw->bitpos & 7) {
        if (!bw_put(bw, 0, 1)) goto done;
    }

    for (i = 0; i < 256; i++) mtf[i] = (u8)i;
    group_count = WINDOW; /* forces selector before first symbol */
    i = 0;
    while (i < m) {
        if (i == start_row) {
            if (!bw_emit_sym(bw, codes, lens, &group_count, 257)) goto done;
            i++;
            continue;
        }
        {
            u8 ch = A[i];
            int idx = 0;
            while (mtf[idx] != ch) idx++;
            if (idx == 0) {
                u32 run = 0;
                u32 j = i;
                while (j < m && j != start_row && A[j] == ch) { run++; j++; }
                /* encode run with code 0/1 sequence: R = 2^k-1 + mask */
                {
                    u32 k = 0, base = 0, mask;
                    while ((base + ((1u << (k + 1)) - 1u)) <= run) {
                        k++;
                        base = (1u << k) - 1u;
                    }
                    if (base > run) { k = 0; base = 0; }
                    /* find largest k with (2^k-1)<=run */
                    {
                        u32 kk = 0;
                        while (((1u << (kk + 1)) - 1u) <= run) kk++;
                        k = kk;
                        base = (1u << k) - 1u;
                        mask = run - base;
                        {
                            u32 jj;
                            for (jj = 0; jj < k; jj++) {
                                int sym = (int)((mask >> jj) & 1u);
                                if (!bw_emit_sym(bw, codes, lens, &group_count, sym)) goto done;
                            }
                        }
                    }
                }
                i += run;
            } else {
                int code_sym = idx + 1;
                if (!bw_emit_sym(bw, codes, lens, &group_count, code_sym)) goto done;
                for (; idx > 0; idx--) mtf[idx] = mtf[idx - 1];
                mtf[0] = ch;
                i++;
            }
        }
    }
    ok = 1;
done:
    free(sa);
    free(A);
    return ok;
}

/* ================================================================== */
/* Build compressed block bytes (without IMPLH/IMPDE tag)             */
/* ================================================================== */
static int compress_lz_block(const u8 *data, u32 n, u32 method, u8 last,
                             int level, Buf *out)
{
    BitWriter bw;
    size_t totalbits, totalbytes;
    u32 csize;
    memset(out, 0, sizeof(*out));
    bw_init(&bw);
    if (!bw_put(&bw, method, 4)) goto oom;
    if (!bw_put(&bw, last, 1)) goto oom;
    if (!bw_put(&bw, n, 20)) goto oom;
    if (!bw_put(&bw, 0, 20)) goto oom; /* csize placeholder */
    if (!bw_put(&bw, 1, 5)) goto oom;  /* extra header bits */
    if (!lz_encode_payload(&bw, data, n, level)) goto oom;
    totalbits = bw.bitpos;
    totalbytes = (totalbits + 7) / 8;
    csize = (u32)totalbytes;
    if (!bw_ensure(&bw, totalbytes * 8 + 8)) goto oom;
    bit_patch(bw.buf, 25, 20, csize);
    out->data = bw.buf;
    out->len = totalbytes;
    out->cap = bw.cap;
    return 1;
oom:
    bw_free(&bw);
    return 0;
}

static int compress_store_block(const u8 *data, u32 n, u8 last, Buf *out)
{
    BitWriter bw;
    u32 csize = n + 6;
    memset(out, 0, sizeof(*out));
    bw_init(&bw);
    if (!bw_put(&bw, METHOD_STORE, 4)) goto oom;
    if (!bw_put(&bw, last, 1)) goto oom;
    if (!bw_put(&bw, n, 20)) goto oom;
    if (!bw_put(&bw, csize, 20)) goto oom;
    bw_align(&bw); /* 48 bits */
    if (!bw_ensure(&bw, (size_t)csize * 8 + 8)) goto oom;
    memcpy(bw.buf + 6, data, n);
    out->data = bw.buf;
    out->len = csize;
    out->cap = bw.cap;
    return 1;
oom:
    bw_free(&bw);
    return 0;
}

static int compress_bwt_block(const u8 *data, u32 n, u8 last, Buf *out)
{
    BitWriter bw;
    size_t totalbits, totalbytes;
    u32 csize;
    memset(out, 0, sizeof(*out));
    bw_init(&bw);
    if (!bw_put(&bw, METHOD_BWT, 4)) goto oom;
    if (!bw_put(&bw, last, 1)) goto oom;
    if (!bw_put(&bw, n, 20)) goto oom;
    if (!bw_put(&bw, 0, 20)) goto oom;
    if (!bwt_encode_into(&bw, data, n)) goto oom;
    totalbits = bw.bitpos;
    totalbytes = (totalbits + 7) / 8;
    csize = (u32)totalbytes;
    if (!bw_ensure(&bw, totalbytes * 8 + 8)) goto oom;
    bit_patch(bw.buf, 25, 20, csize);
    out->data = bw.buf;
    out->len = totalbytes;
    out->cap = bw.cap;
    return 1;
oom:
    bw_free(&bw);
    return 0;
}

static int compress_dir_block(const u8 *data, u32 n, Buf *out)
{
    BitWriter bw;
    size_t totalbits, totalbytes;
    u32 csize;
    memset(out, 0, sizeof(*out));
    bw_init(&bw);
    if (!bw_put(&bw, METHOD_LZ77, 4)) goto oom;
    if (!bw_put(&bw, 1, 1)) goto oom; /* last / flag */
    if (!bw_put(&bw, n, 20)) goto oom;
    if (!bw_put(&bw, 0, 20)) goto oom;
    if (!bw_put(&bw, 1, 5)) goto oom; /* extra bits observed in dir blocks */
    if (!lz_encode_payload(&bw, data, n, 1)) goto oom;
    totalbits = bw.bitpos;
    totalbytes = (totalbits + 7) / 8;
    csize = (u32)totalbytes;
    if (!bw_ensure(&bw, totalbytes * 8 + 8)) goto oom;
    bit_patch(bw.buf, 25, 20, csize);
    out->data = bw.buf;
    out->len = totalbytes;
    out->cap = bw.cap;
    return 1;
oom:
    bw_free(&bw);
    return 0;
}

/* ================================================================== */
/* file system helpers                                                */
/* ================================================================== */
typedef struct {
    u32 size;
    u16 attrib;
    u16 ctime, cdate, mtime, mdate;
    int ok;
} FileInfo;

#ifndef _WIN32
#define _snprintf snprintf
#define _strnicmp strncasecmp
#endif

static int has_wildcard(const char *s)
{
    while (*s) {
        if (*s == '*' || *s == '?') return 1;
        s++;
    }
    return 0;
}

static void normalize_slashes(char *s)
{
    while (*s) {
        if (*s == '/') *s = PATHSEP;
        s++;
    }
}

static int stricmp_win(const char *a, const char *b)
{
    unsigned char ca, cb;
    for (;;) {
        ca = (unsigned char)*a++;
        cb = (unsigned char)*b++;
        ca = (unsigned char)tolower(ca);
        cb = (unsigned char)tolower(cb);
        if (ca != cb) return (int)ca - (int)cb;
        if (!ca) return 0;
    }
}

static const char *base_name(const char *p)
{
    const char *last = p;
    while (*p) {
        if (*p == '\\' || *p == '/' || *p == ':') last = p + 1;
        p++;
    }
    return last;
}

static void archive_base_noext(const char *path, char *out)
{
    char *bn;
    char *dot;
    strncpy(out, path, MAX_PATH_LEN - 1);
    out[MAX_PATH_LEN - 1] = 0;
    normalize_slashes(out);
    bn = (char *)base_name(out);
    dot = strrchr(bn, '.');
    if (dot) *dot = 0;
}

static void archive_volume_path(const char *path, u32 volnum, char *out)
{
    char base[MAX_PATH_LEN];
    archive_base_noext(path, base);
    if (volnum <= 99u)
        sprintf(out, "%s.i%02u", base, (unsigned)volnum);
    else
        sprintf(out, "%s.%03u", base, (unsigned)volnum);
}

static void dos_from_time(const struct tm *tm, u16 *date, u16 *time)
{
    int year = tm->tm_year + 1900;
    if (year < 1980) year = 1980;
    if (year > 2107) year = 2107;
    *date = (u16)(((year - 1980) << 9) | ((tm->tm_mon + 1) << 5) | tm->tm_mday);
    *time = (u16)((tm->tm_hour << 11) | (tm->tm_min << 5) | (tm->tm_sec / 2));
}

static int get_file_info(const char *path, FileInfo *fi)
{
#ifdef _WIN32
    WIN32_FIND_DATAA fd;
    HANDLE h;
    struct _stat st;
    struct tm *tm;
    FILETIME lft;
    WORD fdDate, fdTime;
    memset(fi, 0, sizeof(*fi));
    h = FindFirstFileA(path, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        /* fallback stat */
        if (_stat(path, &st) == 0) {
            tm = localtime(&st.st_mtime);
            fi->size = (u32)st.st_size;
            fi->attrib = 0x20;
            if (tm) {
                dos_from_time(tm, &fi->mdate, &fi->mtime);
                fi->cdate = fi->mdate; fi->ctime = fi->mtime;
            }
            fi->ok = 1;
            return 1;
        }
        return 0;
    }
    FindClose(h);
    fi->size = fd.nFileSizeLow;
    fi->attrib = (u16)fd.dwFileAttributes;
    FileTimeToLocalFileTime(&fd.ftCreationTime, &lft);
    if (FileTimeToDosDateTime(&lft, &fdDate, &fdTime)) {
        fi->cdate = fdDate; fi->ctime = fdTime;
    }
    FileTimeToLocalFileTime(&fd.ftLastWriteTime, &lft);
    if (FileTimeToDosDateTime(&lft, &fdDate, &fdTime)) {
        fi->mdate = fdDate; fi->mtime = fdTime;
    }
    fi->ok = 1;
    return 1;
#else
    struct stat st;
    struct tm *tm;
    memset(fi, 0, sizeof(*fi));
    if (stat(path, &st) != 0) return 0;
    fi->size = (u32)st.st_size;
    fi->attrib = 0x20;
    tm = localtime(&st.st_mtime);
    if (tm) {
        dos_from_time(tm, &fi->mdate, &fi->mtime);
        fi->cdate = fi->mdate; fi->ctime = fi->mtime;
    }
    fi->ok = 1;
    return 1;
#endif
}

static void set_file_time_attrib(const char *path, const DirEntry *de)
{
#ifdef _WIN32
    HANDLE h;
    FILETIME ft, lft;
    WORD d = de->mdate, t = de->mtime;
    if (DosDateTimeToFileTime(d, t, &lft)) {
        LocalFileTimeToFileTime(&lft, &ft);
        h = CreateFileA(path, FILE_WRITE_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            SetFileTime(h, NULL, NULL, &ft);
            CloseHandle(h);
        }
    }
    if (!(de->flags & DFLAG_DIR)) {
        DWORD attr = 0;
        if (de->attrib & 1) attr |= FILE_ATTRIBUTE_READONLY;
        if (de->attrib & 2) attr |= FILE_ATTRIBUTE_HIDDEN;
        if (de->attrib & 4) attr |= FILE_ATTRIBUTE_SYSTEM;
        if (de->attrib & 0x20) attr |= FILE_ATTRIBUTE_ARCHIVE;
        if (attr) SetFileAttributesA(path, attr);
    }
#else
    (void)path; (void)de;
#endif
}

static int make_dir_one(const char *path)
{
#ifdef _WIN32
    if (CreateDirectoryA(path, NULL)) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 1;
    return 0;
#else
    return mkdir(path, 0777) == 0;
#endif
}

static void make_parent_dirs(const char *path)
{
    char tmp[MAX_PATH_LEN];
    size_t i, len;
    strncpy(tmp, path, MAX_PATH_LEN - 1);
    tmp[MAX_PATH_LEN - 1] = 0;
    len = strlen(tmp);
    for (i = 1; i < len; i++) {
        if (tmp[i] == '\\' || tmp[i] == '/') {
            char c = tmp[i];
            tmp[i] = 0;
            if (tmp[i - 1] != ':') make_dir_one(tmp);
            tmp[i] = c;
        }
    }
}

static int wild_match_ci(const char *pat, const char *str)
{
    const char *p, *s, *star_p = NULL, *star_s = NULL;
    p = pat; s = str;
    while (*s) {
        if (*p == '?' || *p == '*') {
            if (*p == '*') {
                star_p = p++;
                star_s = s;
                continue;
            }
            p++; s++;
        } else if (tolower((unsigned char)*p) ==
                   tolower((unsigned char)*s)) {
            p++; s++;
        } else if (star_p) {
            p = star_p + 1;
            s = ++star_s;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == 0;
}

typedef struct {
    char *name;
    char *stored;
    FileInfo fi;
} SrcFile;

typedef struct {
    SrcFile *items;
    size_t count;
    size_t cap;
} SrcList;

static void src_list_free(SrcList *l)
{
    size_t i;
    for (i = 0; i < l->count; i++) {
        free(l->items[i].name);
        free(l->items[i].stored);
    }
    free(l->items);
    l->items = NULL; l->count = l->cap = 0;
}

static int src_list_add(SrcList *l, const char *name, const char *stored,
                        const FileInfo *fi)
{
    size_t sl;
    if (l->count >= l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 32;
        SrcFile *np = (SrcFile *)realloc(l->items, nc * sizeof(SrcFile));
        if (!np) return 0;
        l->items = np; l->cap = nc;
    }
    l->items[l->count].name = (char *)malloc(strlen(name) + 1);
    l->items[l->count].stored = (char *)malloc(strlen(stored) + 1);
    if (!l->items[l->count].name || !l->items[l->count].stored) return 0;
    strcpy(l->items[l->count].name, name);
    sl = strlen(stored);
    if (sl >= MAX_PATH_LEN) sl = MAX_PATH_LEN - 1;
    memcpy(l->items[l->count].stored, stored, sl);
    l->items[l->count].stored[sl] = 0;
    l->items[l->count].fi = *fi;
    l->count++;
    return 1;
}

/* command options */
typedef struct {
    int command;           /* 0=a,1=f,2=u,3=d,4=e,5=l/v,6=r,9=c,11=j,12=?,13=t,10=b */
    int verbose;           /* v command */
    int algorithm;         /* 0 store,1 LZ,2 BWT */
    int alg_set;
    int level;             /* 0,1,2 */
    int multimedia;
    int yes;               /* -y */
    int yes_readonly;
    int no_query;          /* default? */
    int query;             /* -q */
    int query_none;        /* nOne answer to query */
    int recurse;           /* -r */
    int recurse_wild_only; /* -rw */
    int no_progress;       /* -g */
    int store_mode;        /* byte 42A5EB etc: -p- no path */
    int p_nopath;          /* -p- */
    int p_full;            /* -pf */
    int p_rel;             /* -pl */
    char p_trunc[MAX_PATH_LEN];
    int p_trunc_set;
    int outpath_set;
    char outpath[MAX_PATH_LEN];
    int unit_set;
    u32 unit_size;
    int block_set;
    u32 block_size;
    int volume_mode;
    u32 volume_size;
    int volume_prompt;
    int volume_start;
    int sort_mode;         /* -s sort for list/comment */
    int sort_reverse;
    u32 date_from;         /* packed FAT date<<16|time lower bound */
    u32 date_to;           /* upper bound exclusive */
    int date_from_set, date_to_set;
    u32 attr_include;
    u32 attr_exclude;
    int archive_ts;        /* -ts */
    int delete_after;      /* -d */
    int new_only;          /* -n */
    int freshen_extract;   /* -f */
    int archive_bit;       /* -b: 0/1/2 unset/clear/set */
    int comment_mode;      /* -c: 0=off,1=new,2=updated,3=all ; -c- off */
    int arch_comment_mode; /* -i: 0 none,1 prompt,2 file,3 delete */
    int arch_comment_file_set;
    char arch_comment_file[MAX_PATH_LEN];
    int recovery;          /* -e */
    char workdir[MAX_PATH_LEN];
    int workdir_set;
    int use_workdir;
    char listfile[MAX_PATH_LEN]; /* -l output filename */
    int listfile_set;
    int list_stdout;
    char *exclude[256];
    int nexclude;
    char *include[256];
    int ninclude;
    int include_from_listfile;
    u32 block_mem;         /* original dword_43127C not needed */
    char archive_path[MAX_PATH_LEN];
    int switch_error;
    int error_kind; /* 1 unknown, 2 bad command */
    char error_switch[64];
    char error_text[260];
} Options;

/* wildcard match with '*' and '?' not crossing path separators */
static int wild_match_path(const char *pat, const char *str)
{
    const char *p = pat, *s = str, *star_p = NULL, *star_s = NULL;
    while (*s) {
        if (*p == '*') {
            star_p = p++;
            star_s = s;
        } else if (*p == '?' && *s != '\\' && *s != '/') {
            p++; s++;
        } else if (*p != '*' && *p != '?' &&
                   tolower((unsigned char)*p) == tolower((unsigned char)*s)) {
            p++; s++;
        } else if (star_p) {
            if (*star_s == '\\' || *star_s == '/' || *star_s == 0) return 0;
            p = star_p + 1;
            s = ++star_s;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == 0;
}

static int matches_exclude(char **pats, int n, const char *text)
{
    int i;
    for (i = 0; i < n; i++)
        if (wild_match_path(pats[i], text)) return 1;
    return 0;
}

static int matches_any(char **pats, int n, const char *text)
{
    int i;
    for (i = 0; i < n; i++) {
        if (wild_match_ci(pats[i], text)) return 1;
        if (wild_match_ci(pats[i], base_name(text))) return 1;
    }
    return 0;
}

static int is_excluded(Options *o, const char *stored)
{
    return matches_exclude(o->exclude, o->nexclude, stored);
}

static int is_included(Options *o, const char *stored)
{
    if (o->ninclude == 0) return 1;
    return matches_any(o->include, o->ninclude, stored);
}

static int src_compare_dates(const FileInfo *fi, const DirEntry *de)
{
    u32 a = ((u32)fi->mdate << 16) | fi->mtime;
    u32 b = ((u32)de->mdate << 16) | de->mtime;
    return (a > b) ? 1 : 0;
}

static int src_ext_cmp(const char *a, const char *b, int mode)
{
    /* compare extensions for mode 2, otherwise full name */
    (void)mode;
    {
        const char *ea = strrchr(base_name(a), '.');
        const char *eb = strrchr(base_name(b), '.');
        int r;
        if (!ea && !eb) return 0;
        if (!ea) return -1; /* no extension first */
        if (!eb) return 1;
        r = stricmp_win(ea, eb);
        if (r) return r;
    }
    return 0;
}

static void sort_src_list(SrcList *list)
{
    size_t i, j;
    for (i = 1; i < list->count; i++) {
        SrcFile tmp = list->items[i];
        j = i;
        while (j > 0) {
            int c = src_ext_cmp(list->items[j - 1].stored, tmp.stored, 2);
            if (c < 0 || (c == 0 &&
                stricmp_win(list->items[j - 1].stored, tmp.stored) <= 0))
                break;
            list->items[j] = list->items[j - 1];
            j--;
        }
        list->items[j] = tmp;
    }
}

static int add_source_file(SrcList *list, const char *path, Options *o,
                           const char *strip_prefix)
{
    FileInfo fi;
    char stored[MAX_PATH_LEN];
    const char *bp;
    if (!get_file_info(path, &fi)) return 0;
    if (fi.attrib & 0x10) return 0; /* directory */
    if ((fi.attrib & (o->attr_exclude | 0x18u)) != 0) return 0;
    if ((fi.attrib & o->attr_include) != (u16)o->attr_include) return 0;
    /* date filter */
    {
        u32 d = ((u32)fi.mdate << 16) | fi.mtime;
        if (o->date_from_set && d < o->date_from) return 0;
        if (o->date_to_set && d >= o->date_to) return 0;
    }
    strncpy(stored, path, MAX_PATH_LEN - 1);
    stored[MAX_PATH_LEN - 1] = 0;
    normalize_slashes(stored);
    if (o->p_nopath) {
        bp = base_name(path);
        strncpy(stored, bp, MAX_PATH_LEN - 1);
        stored[MAX_PATH_LEN - 1] = 0;
        normalize_slashes(stored);
    } else if (o->p_full) {
#ifdef _WIN32
        char full[MAX_PATH_LEN];
        if (GetFullPathNameA(stored, MAX_PATH_LEN, full, NULL)) {
            char *fp = full;
            if (fp[0] == '\\' && fp[1] == '\\') fp++;
            strncpy(stored, fp, MAX_PATH_LEN - 1);
            stored[MAX_PATH_LEN - 1] = 0;
            normalize_slashes(stored);
        }
#endif
    } else if (o->p_rel) {
        /* strip drive/leading root if present */
        if (stored[1] == ':') {
            char tmp[MAX_PATH_LEN];
            strncpy(tmp, stored + 2, MAX_PATH_LEN - 1);
            tmp[MAX_PATH_LEN - 1] = 0;
            strcpy(stored, tmp);
        }
        while (stored[0] == '\\' || stored[0] == '/') {
            memmove(stored, stored + 1, strlen(stored));
        }
    } else if (strip_prefix && strip_prefix[0]) {
        size_t pl = strlen(strip_prefix);
        if (_strnicmp(stored, strip_prefix, pl) == 0) {
            memmove(stored, stored + pl, strlen(stored + pl) + 1);
        }
    }
    if (o->p_trunc_set) {
        size_t tl = strlen(o->p_trunc);
        if (tl && _strnicmp(stored, o->p_trunc, tl) == 0) {
            memmove(stored, stored + tl, strlen(stored + tl) + 1);
            while (stored[0] == '\\' || stored[0] == '/')
                memmove(stored, stored + 1, strlen(stored));
        }
    }
    if (is_excluded(o, stored)) return 0;
    return src_list_add(list, path, stored, &fi);
}

static int enum_dir_rec(const char *dir, const char *pat, Options *o,
                        SrcList *list, int depth, const char *strip_prefix)
{
    char pattern[MAX_PATH_LEN], subdir[MAX_PATH_LEN];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    if (depth > 64) return 1;
    if (dir[0]) {
        _snprintf(pattern, sizeof(pattern), "%s\\%s", dir, pat);
        pattern[sizeof(pattern) - 1] = 0;
    } else {
        strncpy(pattern, pat, sizeof(pattern) - 1);
        pattern[sizeof(pattern) - 1] = 0;
    }
    h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 1;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
            continue;
        if (dir[0])
            _snprintf(subdir, sizeof(subdir), "%s\\%s", dir, fd.cFileName);
        else
            _snprintf(subdir, sizeof(subdir), "%s", fd.cFileName);
        subdir[sizeof(subdir) - 1] = 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (o->recurse) {
                char subpat[MAX_PATH_LEN];
                if (o->recurse_wild_only) {
                    char *bs = strrchr(pat, '\\');
                    if (bs) strncpy(subpat, bs + 1, sizeof(subpat) - 1);
                    else strncpy(subpat, pat, sizeof(subpat) - 1);
                    subpat[sizeof(subpat) - 1] = 0;
                    if (strcmp(subpat, "*") == 0 || strcmp(subpat, "*.*") == 0)
                        enum_dir_rec(subdir, "*", o, list, depth + 1, strip_prefix);
                } else {
                    enum_dir_rec(subdir, "*", o, list, depth + 1, strip_prefix);
                }
            }
        } else {
            add_source_file(list, subdir, o, strip_prefix);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 1;
}

static int collect_sources(char **args, int nargs, Options *o, SrcList *list)
{
    int ai;
    WIN32_FIND_DATAA fd;
    for (ai = 0; ai < nargs; ai++) {
        char arg[MAX_PATH_LEN];
        const char *a = args[ai];
        if (a[0] == '@') {
            /* list file of names */
            FILE *f = fopen(a + 1, "r");
            if (f) {
                char line[512];
                while (fgets(line, sizeof(line), f)) {
                    size_t l = strlen(line);
                    while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r' ||
                                     line[l - 1] == ' ' || line[l - 1] == '\t'))
                        line[--l] = 0;
                    if (line[0]) {
                        char *sub[1];
                        sub[0] = line;
                        collect_sources(sub, 1, o, list);
                    }
                }
                fclose(f);
            }
            continue;
        }
        strncpy(arg, a, MAX_PATH_LEN - 1);
        arg[MAX_PATH_LEN - 1] = 0;
        normalize_slashes(arg);
        if (has_wildcard(arg)) {
            /* split directory prefix and pattern */
            char *slash = strrchr(arg, '\\');
            if (slash) {
                char dir[MAX_PATH_LEN], prefix[MAX_PATH_LEN];
                size_t dl = (size_t)(slash - arg);
                memcpy(dir, arg, dl);
                dir[dl] = 0;
                memcpy(prefix, arg, dl + 1);
                prefix[dl + 1] = 0;
                enum_dir_rec(dir, slash + 1, o, list, 0, prefix);
            } else {
                enum_dir_rec("", arg, o, list, 0, "");
            }
        } else {
            HANDLE h = FindFirstFileA(arg, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                FindClose(h);
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    /* original does not add a plain directory argument */
                } else {
                    char prefix[MAX_PATH_LEN];
                    char *slash = strrchr(arg, '\\');
                    if (slash) {
                        size_t dl = (size_t)(slash - arg);
                        memcpy(prefix, arg, dl + 1);
                        prefix[dl + 1] = 0;
                    } else {
                        prefix[0] = 0;
                    }
                    add_source_file(list, arg, o, prefix);
                }
            }
        }
    }
    sort_src_list(list);
    return 1;
}

/* ================================================================== */
/* archive builder                                                    */
/* ================================================================== */
typedef struct {
    DirEntry de;
    u8 *data;
    u32 data_len;
} OutEntry;

typedef struct {
    OutEntry *items;
    u32 count;
    u32 cap;
} OutList;

static void out_list_free(OutList *l)
{
    u32 i;
    for (i = 0; i < l->count; i++)
        if (l->items[i].data) free(l->items[i].data);
    free(l->items);
    l->items = NULL; l->count = l->cap = 0;
}

static int out_list_add(OutList *l, const DirEntry *de, u8 *data, u32 len)
{
    if (l->count >= l->cap) {
        u32 nc = l->cap ? l->cap * 2 : 16;
        OutEntry *np = (OutEntry *)realloc(l->items, (size_t)nc * sizeof(OutEntry));
        if (!np) return 0;
        l->items = np; l->cap = nc;
    }
    memset(&l->items[l->count], 0, sizeof(OutEntry));
    l->items[l->count].de = *de;
    l->items[l->count].data = data;
    l->items[l->count].data_len = len;
    l->count++;
    return 1;
}

static void init_de_from_fi(DirEntry *de, const char *name, const FileInfo *fi)
{
    memset(de, 0, sizeof(*de));
    de->ver = 0x205A;
    de->attrib = fi->attrib;
    de->ctime = fi->ctime; de->cdate = fi->cdate;
    de->mtime = fi->mtime; de->mdate = fi->mdate;
    strncpy(de->name, name, MAX_PATH_LEN - 1);
    de->name[MAX_PATH_LEN - 1] = 0;
    de->namelen = (u16)strlen(de->name);
    de->esize = fi->size;
    de->flags = 0;
}

static void e8_encode_short(u8 *data, u32 n)
{
    u32 i = 0;
    u32 end = (n >= 2) ? n - 2 : 0;
    while (i < end) {
        u8 c = data[i++];
        if (c == 0xE8) {
            u32 u = (u32)data[i] | ((u32)data[i + 1] << 8);
            u = (u16)(u + (u16)i);
            data[i] = (u8)(u & 0xFF);
            data[i + 1] = (u8)((u >> 8) & 0xFF);
            i += 2;
        }
    }
}

static void e8_encode_long(u8 *data, u32 n)
{
    u32 i = 0;
    u32 end = (n >= 4) ? n - 4 : 0;
    while (i < end) {
        u8 c = data[i++];
        if (c == 0xE8) {
            u32 j = i;
            u32 oldv = rd32(data + i);
            u32 nv = oldv + j;
            if (nv >= n) {
                if (oldv < n) nv = n - 1 - nv;
                else nv = oldv;
            }
            wr32(data + i, nv);
            i += 4;
        }
    }
}

static u8 detect_e8_filter(const u8 *data, u32 n)
{
    if (n >= 32 && data[0] == 0x4D && data[1] == 0x5A) {
        u32 pe = rd16(data + 60);
        if (pe + 2 <= n && rd16(data + pe) == 0x4550u)
            return DFLAG_E8LONG;
        return DFLAG_E8SHORT;
    }
    return 0;
}

/* build complete archive file into out */
static int build_archive(OutList *list, Options *o, const char *archcomment,
                         int archcomment_len, Buf *out)
{
    u32 i;
    size_t diroffset, cmoffset = 0;
    u32 unit_size;
    u32 block_limit;
    Buf dirchunk;

    memset(out, 0, sizeof(*out));
    memset(&dirchunk, 0, sizeof(dirchunk));
    if (!buf_reserve(out, 65536)) return 0;
    out->len = IMP_HEADER_SIZE;
    memset(out->data, 0, out->len);

    unit_size = o->unit_set ? o->unit_size : (4u * 1024u * 1024u);
    if (!unit_size) unit_size = 4u * 1024u * 1024u;
    block_limit = o->block_set ? o->block_size : 1024000u;
    if (block_limit < 1024) block_limit = 1024;
    if (block_limit > 1040000u) block_limit = 1040000u;

    /* precompute simple crc fields for entries and assign units */
    {
        u32 idx = 0;
        while (idx < list->count) {
            u32 j, unit_start, unit_end;
            size_t unit_tag_off;
            Buf unit;
            u32 ustart_idx, uend_idx;
            if (list->items[idx].de.flags & DFLAG_DIR) { idx++; continue; }
            /* determine entries of this unit */
            ustart_idx = idx;
            {
                u32 cur = 0;
                u32 k = idx;
                while (k < list->count) {
                    u32 esz;
                    if (list->items[k].de.flags & DFLAG_DIR) { k++; continue; }
                    if (cur > 0 && cur >= unit_size) break;
                    esz = (u32)(LOCAL_HEADER_SIZE + strlen(list->items[k].de.name) +
                                list->items[k].data_len + 4);
                    cur += esz;
                    k++;
                }
                uend_idx = k;
            }
            memset(&unit, 0, sizeof(unit));
            unit_tag_off = out->len;
            if (!buf_append(out, "IMPLH\0", 6)) return 0;
            for (j = ustart_idx; j < uend_idx; j++) {
                DirEntry *de = &list->items[j].de;
                u8 lh[LOCAL_HEADER_SIZE];
                u8 tmp[LOCAL_HEADER_SIZE];
                u8 crcbuf[4];
                u16 lcrc;
                u32 namelen;
                u32 crc;
                u8 *payload;
                u8 *encoded = NULL;
                u8 e8flag;
                if (de->flags & DFLAG_DIR) continue;
                unit_start = (u32)unit.len;
                de->fpos = (u32)(unit_tag_off);
                de->unitpos = unit_start;
                de->namelen = (u16)strlen(de->name);
                namelen = de->namelen;
                if (namelen >= MAX_PATH_LEN) { namelen = MAX_PATH_LEN - 1; de->namelen = (u16)namelen; }
                de->flags = (u8)(de->flags & ~(DFLAG_E8SHORT | DFLAG_E8LONG));
                de->extra = 0;
                de->esize = list->items[j].data_len;
                crc = crc32_buf(list->items[j].data, list->items[j].data_len);
                de->crc = crc;
                payload = list->items[j].data;
                e8flag = detect_e8_filter(list->items[j].data,
                                          list->items[j].data_len);
                if (e8flag) {
                    de->flags |= e8flag;
                    encoded = (u8 *)malloc(list->items[j].data_len ?
                                           list->items[j].data_len : 1);
                    if (!encoded) { buf_free(&unit); return 0; }
                    memcpy(encoded, list->items[j].data,
                           list->items[j].data_len);
                    if (e8flag == DFLAG_E8SHORT)
                        e8_encode_short(encoded, list->items[j].data_len);
                    else
                        e8_encode_long(encoded, list->items[j].data_len);
                    payload = encoded;
                }
                memset(tmp, 0, sizeof(tmp));
                wr32(tmp, de->esize);
                wr16(tmp + 4, de->namelen);
                wr16(tmp + 6, de->ver);
                tmp[8] = tmp[9] = 0;
                tmp[10] = de->flags;
                crc = crc_update_raw(0xFFFFFFFFu, tmp, LOCAL_HEADER_SIZE);
                crc = crc_update_raw(crc, de->name, namelen);
                lcrc = (u16)~crc;
                wr16(tmp + 8, lcrc);
                memcpy(lh, tmp, LOCAL_HEADER_SIZE);
                if (!buf_append(&unit, lh, LOCAL_HEADER_SIZE)) { if (encoded) free(encoded); buf_free(&unit); return 0; }
                if (!buf_append(&unit, de->name, namelen)) { if (encoded) free(encoded); buf_free(&unit); return 0; }
                if (!buf_append(&unit, payload, list->items[j].data_len)) { if (encoded) free(encoded); buf_free(&unit); return 0; }
                if (encoded) free(encoded);
                wr32(crcbuf, de->crc);
                if (!buf_append(&unit, crcbuf, 4)) { buf_free(&unit); return 0; }
            }
            /* compress unit into blocks */
            {
                size_t off = 0;
                if (unit.len == 0) {
                    /* still emit empty store block? */
                    Buf blk;
                    if (!compress_store_block(unit.data, 0, 1, &blk)) { buf_free(&unit); return 0; }
                    if (!buf_append(out, blk.data, blk.len)) { buf_free(&blk); buf_free(&unit); return 0; }
                    buf_free(&blk);
                }
                while (off < unit.len) {
                    u32 chunk = (u32)(unit.len - off);
                    u8 last;
                    Buf blk;
                    if (chunk > block_limit) chunk = block_limit;
                    last = (u8)((off + chunk >= unit.len) ? 1 : 0);
                    if (o->algorithm == 0) {
                        if (!compress_store_block(unit.data + off, chunk, last, &blk)) { buf_free(&unit); return 0; }
                    } else if (o->algorithm == 2) {
                        if (chunk >= 16) {
                            if (!compress_bwt_block(unit.data + off, chunk, last, &blk)) { buf_free(&unit); return 0; }
                        } else {
                            if (!compress_store_block(unit.data + off, chunk, last, &blk)) { buf_free(&unit); return 0; }
                        }
                    } else {
                        u32 meth = o->multimedia ? METHOD_LZ77_MM : METHOD_LZ77;
                        if (!compress_lz_block(unit.data + off, chunk, meth, last, o->level, &blk)) { buf_free(&unit); return 0; }
                    }
                    if (!buf_append(out, blk.data, blk.len)) { buf_free(&blk); buf_free(&unit); return 0; }
                    buf_free(&blk);
                    off += chunk;
                }
            }
            buf_free(&unit);
            idx = uend_idx;
            (void)unit_end;
        }
    }

    /* directory */
    diroffset = out->len;
    for (i = 0; i < list->count; i++) {
        DirEntry *de = &list->items[i].de;
        u8 eh[IMP_DIR_ENTRY_SIZE];
        size_t esz;
        u8 tmp[IMP_DIR_ENTRY_SIZE];
        u32 crc;
        u16 entcrc;
        if (de->flags & DFLAG_DIR) {
            de->esize = 0;
            de->fpos = 0;
            de->unitpos = 0;
            de->crc = 0;
        }
        de->namelen = (u16)strlen(de->name);
        de->commlen = (u8)strlen(de->comment);
        de->extra = 0;
        esz = IMP_DIR_ENTRY_SIZE + de->namelen + de->commlen;
        if (dirchunk.len > 0 && dirchunk.len + esz > IMPDIRBLOCK) {
            Buf db;
            if (!compress_dir_block(dirchunk.data, (u32)dirchunk.len, &db)) { buf_free(&dirchunk); return 0; }
            if (!buf_append(out, "IMPDE\0", 6)) { buf_free(&db); buf_free(&dirchunk); return 0; }
            if (!buf_append(out, db.data, db.len)) { buf_free(&db); buf_free(&dirchunk); return 0; }
            buf_free(&db);
            dirchunk.len = 0;
        }
        memset(eh, 0, sizeof(eh));
        wr16(eh, de->ver);
        wr16(eh + 2, de->disk);
        wr32(eh + 4, de->fpos);
        wr16(eh + 8, de->attrib);
        eh[10] = de->commlen;
        eh[11] = de->flags;
        wr32(eh + 12, de->unitpos);
        wr32(eh + 16, de->esize);
        wr32(eh + 20, de->crc);
        wr16(eh + 24, de->extra);
        wr16(eh + 26, de->namelen);
        wr16(eh + 28, de->ctime);
        wr16(eh + 30, de->cdate);
        wr16(eh + 32, de->mtime);
        wr16(eh + 34, de->mdate);
        wr16(eh + 36, 0);
        memcpy(tmp, eh, sizeof(tmp));
        crc = crc_update_raw(0xFFFFFFFFu, tmp, IMP_DIR_ENTRY_SIZE);
        crc = crc_update_raw(crc, de->name, de->namelen);
        if (de->commlen) crc = crc_update_raw(crc, de->comment, de->commlen);
        entcrc = (u16)~crc;
        wr16(eh + 36, entcrc);
        de->entcrc = entcrc;
        if (!buf_append(&dirchunk, eh, IMP_DIR_ENTRY_SIZE)) { buf_free(&dirchunk); return 0; }
        if (!buf_append(&dirchunk, de->name, de->namelen)) { buf_free(&dirchunk); return 0; }
        if (de->commlen && !buf_append(&dirchunk, de->comment, de->commlen)) { buf_free(&dirchunk); return 0; }
    }
    if (dirchunk.len > 0) {
        Buf db;
        if (!compress_dir_block(dirchunk.data, (u32)dirchunk.len, &db)) { buf_free(&dirchunk); return 0; }
        if (!buf_append(out, "IMPDE\0", 6)) { buf_free(&db); buf_free(&dirchunk); return 0; }
        if (!buf_append(out, db.data, db.len)) { buf_free(&db); buf_free(&dirchunk); return 0; }
        buf_free(&db);
    }
    buf_free(&dirchunk);

    /* archive comment */
    if (archcomment && archcomment_len > 0) {
        u8 ch[4];
        if (archcomment_len > 4095) archcomment_len = 4095;
        cmoffset = out->len;
        wr16(ch, (u16)archcomment_len);
        wr16(ch + 2, crc16_buf(archcomment, (size_t)archcomment_len));
        if (!buf_append(out, ch, 4)) return 0;
        if (!buf_append(out, archcomment, (size_t)archcomment_len)) return 0;
    }

    /* fill header */
    memset(out->data, 0, IMP_HEADER_SIZE);
    wr32(out->data, IMP_SIG);
    wr32(out->data + 4, (u32)diroffset);
    wr32(out->data + 8, list->count);
    wr32(out->data + 12, 0);
    wr32(out->data + 16, (u32)cmoffset);
    wr32(out->data + 20, (u32)out->len);
    wr32(out->data + 24, (u32)(diroffset - IMP_HEADER_SIZE));
    wr16(out->data + 28, 0);
    wr16(out->data + 30, 0);
    wr16(out->data + 32, 0);
    wr16(out->data + 34, 0);
    wr16(out->data + 36, 0);
    wr16(out->data + 38, 0);
    wr16(out->data + 40, 0);
    wr16(out->data + 40, crc16_buf(out->data, IMP_HEADER_SIZE));
    return 1;
}

/* ================================================================== */
/* display helpers                                                    */
/* ================================================================== */
static const char *month_names[13] = {
    "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec","???"
};

static void attr_string(u16 attrib, char out[6])
{
    memset(out, '.', 5);
    out[5] = 0;
    if (attrib & 0x20) out[0] = 'A';
    if (attrib & 0x08) out[1] = 'V';
    if (attrib & 0x04) out[2] = 'S';
    if (attrib & 0x02) out[3] = 'H';
    if (attrib & 0x01) out[4] = 'R';
}

static const char *os_string(u16 ver)
{
    u32 v = (u32)ver >> 12;
    if (v == 0) return " DOS ";
    if (v == 1) return "Win16";
    if (v == 2) return "Win32";
    return "  ?  ";
}

static void format_time_str(u16 time, char *out, size_t outsz,
                            int two_digit_hour)
{
    int hour = (time >> 11) & 31;
    int min = (time >> 5) & 63;
    int pm = (hour >= 12);
    if (hour > 12) hour -= 12;
    if (hour == 0) hour = 12;
    if (two_digit_hour)
        sprintf(out, "%02d:%02d%s", hour, min, pm ? "pm" : "am");
    else
        sprintf(out, "%2d:%02d%s", hour, min, pm ? "pm" : "am");
    (void)outsz;
}

static void list_print_entry(const DirEntry *de, Options *o, u32 unitno)
{
    char attr[6];
    char tbuf[32];
    attr_string(de->attrib, attr);
    if (o->command == 5 && o->verbose) {
        int mon_i = ((de->cdate >> 5) & 15) - 1;
        int mon_m = ((de->mdate >> 5) & 15) - 1;
        int hour_c, hour_m, pm_c, pm_m;
        char *tc, *tm;
        if (mon_i > 12 || mon_i < 0) mon_i = 12;
        if (mon_m > 12 || mon_m < 0) mon_m = 12;
        hour_c = (de->ctime >> 11) & 31;
        pm_c = hour_c >= 12;
        hour_m = (de->mtime >> 11) & 31;
        pm_m = hour_m >= 12;
        if (hour_c > 12) hour_c -= 12;
        if (hour_c == 0) hour_c = 12;
        if (hour_m > 12) hour_m -= 12;
        if (hour_m == 0) hour_m = 12;
        tc = pm_c ? "pm" : "am";
        tm = pm_m ? "pm" : "am";
        printf("%s", de->name);
        if (de->comment[0]) printf(" - %s", de->comment);
        printf("\n%10u  %s %02d %04d %02d:%02d%s  %s %02d %04d %02d:%02d%s  %s %s %9u\n",
               de->esize,
               month_names[mon_i], de->cdate & 31,
               ((de->cdate >> 9) & 127) + 1980,
               hour_c, (de->ctime >> 5) & 63, tc,
               month_names[mon_m], de->mdate & 31,
               ((de->mdate >> 9) & 127) + 1980,
               hour_m, (de->mtime >> 5) & 63, tm,
               attr, os_string(de->ver), unitno);
    } else {
        int mon = ((de->mdate >> 5) & 15) - 1;
        if (mon > 12 || mon < 0) mon = 12;
        format_time_str(de->mtime, tbuf, sizeof(tbuf), 0);
        printf("%10u %s %02d %04d %s %s %s\n",
               de->esize, month_names[mon], de->mdate & 31,
               ((de->mdate >> 9) & 127) + 1980, tbuf, attr, de->name);
    }
}

static void print_total_summary(const OutList *list, const Buf *archive_out)
{
    u32 i, files = 0;
    u32 total = 0;
    u32 csize = 0;
    for (i = 0; i < list->count; i++) {
        if (list->items[i].de.flags & DFLAG_DIR) continue;
        files++;
        total += list->items[i].de.esize;
    }
    if (archive_out && archive_out->len >= 42)
        csize = rd32(archive_out->data + 24);
    if (total) {
        u32 pct = (u32)(((double)csize * 1000.0) / (double)total);
        pct = (pct + 5) / 10;
        printf("\nTotal: %lu bytes in %lu file%s\n", (ulong)total,
               (ulong)files, files == 1 ? "" : "s");
        printf("Compressed size: %lu bytes (%lu%% of original)\n",
               (ulong)csize, (ulong)pct);
    } else {
        printf("\nTotal: %lu bytes in %lu file%s\n", (ulong)total,
               (ulong)files, files == 1 ? "" : "s");
    }
}

/* ================================================================== */
/* commands                                                           */
/* ================================================================== */
static int list_cmp(Archive *ar, Options *o, u32 ia, u32 ib)
{
    DirEntry *a = &ar->entries[ia];
    DirEntry *b = &ar->entries[ib];
    int r = 0;
    if (o->sort_mode == 2) {
        const char *ea = strrchr(base_name(a->name), '.');
        const char *eb = strrchr(base_name(b->name), '.');
        if (!ea && !eb) r = 0;
        else if (!ea) r = -1;
        else if (!eb) r = 1;
        else r = stricmp_win(ea, eb);
    }
    if (r == 0) {
        switch (o->sort_mode) {
        case 4: {
            u32 da = ((u32)a->mdate << 16) | a->mtime;
            u32 db = ((u32)b->mdate << 16) | b->mtime;
            r = (da < db) ? -1 : (da > db ? 1 : 0);
            break;
        }
        case 3:
            r = (a->esize < b->esize) ? -1 : (a->esize > b->esize ? 1 : 0);
            break;
        default:
            r = stricmp_win(a->name, b->name);
            break;
        }
    }
    if (o->sort_reverse) r = -r;
    return r;
}

static int cmd_list(Archive *ar, Options *o, char **args, int nargs)
{
    u32 i;
    int skipped = 0;
    ulong total = 0;
    u32 files = 0;
    u32 newest = 0;
    u16 new_mdate = 0, new_mtime = 0;
    int have_newest = 0;
    u32 prev_fpos = 0xFFFFFFFFu;
    u32 unitno = 0;
    u32 *order = NULL;
    u32 norder = 0;

    if (ar->flags & HFLAG_BLOWFISH) {
        fprintf(stderr, "Deciphering not supported in this version of IMP.\n");
        return RET_OPENERR;
    }
    if (!ar->nentries) {
        printf("Archive \"%s\" contains no files.\n", o->archive_path);
        return RET_DAMAGED; /* original RET_DAMAGED? dword_42A615=3; RET_* 3 */
    }
    if (ar->has_archcomment) {
        printf("\n%s\n", ar->archcomment);
    }
    order = (u32 *)malloc((size_t)ar->nentries * sizeof(u32));
    if (!order) return RET_OUTOFMEMORY;
    for (i = 0; i < ar->nentries; i++) {
        DirEntry *de = &ar->entries[i];
        u32 packed;
        if (de->flags & DFLAG_DIR) continue;
        if (!is_included(o, de->name) || is_excluded(o, de->name)) {
            skipped = 1;
            continue;
        }
        packed = ((u32)de->mdate << 16) | de->mtime;
        if (o->date_from_set && packed < o->date_from) { skipped = 1; continue; }
        if (o->date_to_set && packed >= o->date_to) { skipped = 1; continue; }
        order[norder++] = i;
    }
    if (o->sort_mode) {
        u32 a, b;
        for (a = 1; a < norder; a++) {
            u32 tmp = order[a];
            b = a;
            while (b > 0 && list_cmp(ar, o, order[b - 1], tmp) > 0) {
                order[b] = order[b - 1];
                b--;
            }
            order[b] = tmp;
        }
    }
    if (norder == 0) {
        free(order);
        return 0;
    }
    if (o->verbose) {
        printf("Name/Comment\n");
        printf("   Size           Created              Modified       Attr   OS     Unit\n");
        printf("----------  -------------------  -------------------  ----- ----- ---------\n");
    } else {
        printf("   Size       Last Modified    Attr  Name\n");
        printf("---------- ------------------- ----- ------------------------------------------\n");
    }
    for (i = 0; i < norder; i++) {
        DirEntry *de = &ar->entries[order[i]];
        u32 packed = ((u32)de->mdate << 16) | de->mtime;
        if (de->fpos != prev_fpos) { prev_fpos = de->fpos; unitno++; }
        list_print_entry(de, o, unitno);
        files++;
        total += de->esize;
        if (!have_newest || packed > newest) {
            newest = packed;
            new_mdate = de->mdate;
            new_mtime = de->mtime;
            have_newest = 1;
        }
    }
    free(order);
    if (skipped) {
        int mon = ((new_mdate >> 5) & 15) - 1;
        int hour;
        int pm;
        char *ap;
        if (mon > 12 || mon < 0) mon = 12;
        hour = (new_mtime >> 11) & 31;
        pm = hour >= 12;
        if (hour > 12) hour -= 12;
        if (hour == 0) hour = 12;
        ap = pm ? "pm" : "am";
        printf("\nTotal: %lu bytes in %lu file%s\nNewest file dated %s-%d-%04d %d:%02d%s\n",
               (ulong)total, (ulong)files, files == 1 ? "" : "s",
               month_names[mon], new_mdate & 31,
               ((new_mdate >> 9) & 127) + 1980,
               hour, (new_mtime >> 5) & 63, ap);
    } else {
        int mon = ((new_mdate >> 5) & 15) - 1;
        int hour, pm;
        char *ap;
        u32 pct = 0;
        if (mon > 12 || mon < 0) mon = 12;
        hour = (new_mtime >> 11) & 31;
        pm = hour >= 12;
        if (hour > 12) hour -= 12;
        if (hour == 0) hour = 12;
        ap = pm ? "pm" : "am";
        if (total) {
            u32 v = (u32)(((double)ar->csize * 1000.0) / (double)total);
            pct = (v + 5) / 10;
        }
        printf("\nTotal: %lu bytes in %lu file%s\nCompressed size: %lu bytes (%lu%% of original)\n",
               (ulong)total, (ulong)files, files == 1 ? "" : "s",
               (ulong)ar->csize, (ulong)pct);
        if (have_newest)
            printf("Newest file modified %s %d %04d %d:%02d%s\n",
                   month_names[mon], new_mdate & 31,
                   ((new_mdate >> 9) & 127) + 1980,
                   hour, (new_mtime >> 5) & 63, ap);
    }
    return 0;
}

static int ask_file_query(const char *verb, const char *name, Options *o)
{
    char ans[64];
    if (!o->query) return 1;
    if (o->query_none) return 0;
    printf("%s \"%s\" (%s)? ", verb, name, "Yes/No/All/nOne");
    fflush(stdout);
    if (!fgets(ans, sizeof(ans), stdin)) return 0;
    switch (tolower((unsigned char)ans[0])) {
    case 'y': return 1;
    case 'a': o->query = 0; return 1;
    case 'o': o->query_none = 1; return 0;
    default: return 0;
    }
}

static int write_output_file(const char *path, const u8 *data, u32 size)
{
    FILE *f;
    make_parent_dirs(path);
    f = fopen(path, "wb");
    if (!f) return 0;
    if (size && fwrite(data, 1, size, f) != size) { fclose(f); return 0; }
    if (fclose(f) != 0) return 0;
    return 1;
}

static int cmd_extract(Archive *ar, Options *o, char **args, int nargs)
{
    u32 i;
    int matched = 0;
    int errors = 0;
    if (ar->flags & HFLAG_BLOWFISH) {
        fprintf(stderr, "Deciphering not supported in this version of IMP.\n");
        return RET_OPENERR;
    }
    printf("Searching archive \"%s\"\n", o->archive_path);
    if (ar->has_archcomment) printf("\n%s\n", ar->archcomment);
    for (i = 0; i < ar->nentries; i++) {
        DirEntry *de = &ar->entries[i];
        char dest[MAX_PATH_LEN * 2];
        u32 packed;
        u8 *data = NULL;
        u32 dsize = 0;
        int r;
        if (!is_included(o, de->name) || is_excluded(o, de->name)) continue;
        packed = ((u32)de->mdate << 16) | de->mtime;
        if (o->date_from_set && packed < o->date_from) continue;
        if (o->date_to_set && packed >= o->date_to) continue;
        if (de->flags & DFLAG_DIR) {
            matched++;
            {
            const char *nm = o->p_nopath ? base_name(de->name) : de->name;
            if (!o->p_nopath) {
                dest[0] = 0;
                if (o->outpath_set) {
                    strcpy(dest, o->outpath);
                    if (dest[0] && dest[strlen(dest) - 1] != PATHSEP &&
                        dest[strlen(dest) - 1] != '\\' &&
                        dest[strlen(dest) - 1] != '/') {
                        size_t l = strlen(dest);
                        dest[l] = PATHSEP; dest[l + 1] = 0;
                    }
                }
                strncat(dest, nm, sizeof(dest) - strlen(dest) - 1);
                make_parent_dirs(dest);
                make_dir_one(dest);
            }
            }
            continue;
        }
        {
            const char *nm = de->name;
            if (o->p_nopath) nm = base_name(nm);
            dest[0] = 0;
            if (o->p_trunc_set) {
                size_t tl = strlen(o->p_trunc);
                if (tl && _strnicmp(nm, o->p_trunc, tl) == 0) {
                    nm += tl;
                    while (*nm == '\\' || *nm == '/') nm++;
                }
            }
            if (o->outpath_set) {
                size_t l;
                strncpy(dest, o->outpath, sizeof(dest) - 1);
                dest[sizeof(dest) - 1] = 0;
                l = strlen(dest);
                if (l && dest[l - 1] != PATHSEP && dest[l - 1] != '\\' &&
                    dest[l - 1] != '/') {
                    dest[l] = PATHSEP; dest[l + 1] = 0;
                }
            }
            strncat(dest, nm, sizeof(dest) - strlen(dest) - 1);
        }
        matched++;
        if (o->listfile_set || o->list_stdout) {
            FILE *lf = NULL;
            if (o->listfile_set) lf = fopen(o->listfile, "wb");
            else lf = stdout;
            if (lf) {
                fprintf(lf, "%s\r\n", de->name);
                if (o->listfile_set) fclose(lf);
            }
            continue;
        }
        if (!ask_file_query("Extract", dest, o)) continue;
        if (o->freshen_extract) {
            FileInfo ofi;
            if (get_file_info(dest, &ofi)) {
                if (((u32)ofi.mdate << 16) + ofi.mtime >= packed) {
                    continue;
                }
            }
        }
        {
            FILE *testf = fopen(dest, "rb");
            if (testf) {
                fclose(testf);
                if (!o->yes) {
                    char ans[64];
                    printf("File \"%s\" already exists. Overwrite (%s)? ",
                           dest, "Yes/No/All/nOne/Rename");
                    fflush(stdout);
                    if (!fgets(ans, sizeof(ans), stdin)) continue;
                    if (tolower((unsigned char)ans[0]) != 'y' &&
                        tolower((unsigned char)ans[0]) != 'a') continue;
                }
            }
        }
        r = decode_entry_data(ar, de, &data, &dsize);
        if (r < 0) {
            print_error_code(r, o->archive_path, de->name);
            errors++;
            continue;
        }
        if (!write_output_file(dest, data, dsize)) {
            fprintf(stderr, "Cannot create \"%s\"\n", dest);
            free(data);
            return RET_IO;
        }
        {
            DirEntry tmpde = *de;
            if (o->archive_bit == 1) tmpde.attrib &= (u16)~0x20u;
            else if (o->archive_bit == 2) tmpde.attrib |= 0x20u;
            set_file_time_attrib(dest, &tmpde);
        }
        if (crc32_buf(data, dsize) != de->crc) {
            fprintf(stderr, "File fails error check.\n");
            errors++;
        }
        free(data);
        if (!o->no_progress && !o->yes) { }
        printf("Extracting %s", dest);
        if (de->comment[0]) printf(" - %s\n", de->comment);
        else printf("\n");
    }
    if (!matched) {
        printf("No matching files found.\n");
        return 3;
    }
    if (errors) {
        printf("%d file%s ha%s errors.\n", errors, errors == 1 ? "" : "s",
               errors == 1 ? "s" : "ve");
        return 5;
    }
    return 0;
}

static int cmd_test(Archive *ar, Options *o)
{
    u32 i;
    int errors = 0;
    int matched = 0;
    if (ar->flags & HFLAG_BLOWFISH) {
        fprintf(stderr, "Deciphering not supported in this version of IMP.\n");
        return RET_OPENERR;
    }
    printf("Testing archive \"%s\"\n", o->archive_path);
    for (i = 0; i < ar->nentries; i++) {
        DirEntry *de = &ar->entries[i];
        u32 packed;
        u8 *data = NULL;
        u32 dsize = 0;
        int r;
        if (de->flags & DFLAG_DIR) continue;
        if (!is_included(o, de->name) || is_excluded(o, de->name)) continue;
        packed = ((u32)de->mdate << 16) | de->mtime;
        if (o->date_from_set && packed < o->date_from) continue;
        if (o->date_to_set && packed >= o->date_to) continue;
        matched++;
        r = decode_entry_data(ar, de, &data, &dsize);
        if (r < 0) {
            printf("\"%s\" fails error check.\n", de->name);
            errors++;
            continue;
        }
        if (crc32_buf(data, dsize) != de->crc) {
            printf("\"%s\" fails error check.\n", de->name);
            errors++;
        }
        free(data);
    }
    if (!matched) {
        printf("No matching files found.\n");
        return 3;
    }
    if (!errors) {
        printf("No errors found.\n");
        return 0;
    }
    printf("%d file%s ha%s errors.\n", errors, errors == 1 ? "" : "s",
           errors == 1 ? "s" : "ve");
    return 5;
}

/* ================================================================== */
/* ZIP extraction support (store / deflate)                           */
/* ================================================================== */
static int inflate_decode_sym(BR *br, const int *tt, const int *chain,
                              const u8 *lens, int ttbits)
{
    int code = tt[br_peek(br, ttbits) & ((1 << ttbits) - 1)];
    if (code < 0) {
        u32 h;
        if (code == -MAX_NCODES) return -1;
        h = br_peek(br, MAXCODELEN) >> ttbits;
        code = -code;
        do {
            code = chain[code * 2 + (int)(h & 1u)];
            h >>= 1;
        } while (code > 0);
        if (code == -MAX_NCODES) return -1;
        code = -code;
    }
    br_skip(br, lens[code]);
    return code;
}

static int inflate_data(const u8 *in, size_t inlen, u8 **outp, u32 outsize)
{
    static const u16 len_base[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,
        115,131,163,195,227,258
    };
    static const u8 len_extra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const u16 dist_base[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const u8 dist_extra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    static const u8 cl_order[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };
    u8 *out = NULL;
    Buf obl;
    BR br;
    int final = 0;
    int ok = 0;
    memset(&obl, 0, sizeof(obl));
    out = (u8 *)malloc(outsize ? outsize : 1);
    if (!out) return 0;
    br_init(&br, in, inlen, 0);
    while (!final) {
        u32 btype;
        final = (int)(br_get(&br, 1) & 1u);
        btype = br_get(&br, 2) & 3u;
        if (btype == 0) {
            u32 len, nlen;
            size_t bp;
            if (br.bitpos & 7) br.bitpos = (br.bitpos + 7) & ~(size_t)7;
            bp = br.bitpos >> 3;
            if (bp + 4 > inlen) goto done;
            len = rd16(in + bp);
            nlen = rd16(in + bp + 2);
            if ((len ^ nlen) != 0xFFFFu) goto done;
            bp += 4;
            if (bp + len > inlen) goto done;
            if (obl.len + len > outsize) goto done;
            if (!buf_append(&obl, in + bp, len)) goto done;
            br.bitpos = (bp + len) * 8;
        } else if (btype == 1 || btype == 2) {
            u8 llens[288], dlens[32];
            int lit_tt[LLTTSIZE], lit_chain[288 * 2];
            int dist_tt[DTTSIZE], dist_chain[288 * 2];
            u32 hlit, hdist;
            if (btype == 1) {
                int i;
                for (i = 0; i < 144; i++) llens[i] = 8;
                for (i = 144; i < 256; i++) llens[i] = 9;
                for (i = 256; i < 280; i++) llens[i] = 7;
                for (i = 280; i < 288; i++) llens[i] = 8;
                for (i = 0; i < 32; i++) dlens[i] = 5;
                hlit = 288; hdist = 32;
            } else {
                u8 clens[19];
                u8 all_lens[320];
                int cl_tt[128], cl_chain[288 * 2];
                u32 hclen, idx;
                u32 clcodes[19];
                int i;
                hlit = br_get(&br, 5) + 257;
                hdist = br_get(&br, 5) + 1;
                hclen = br_get(&br, 4) + 4;
                if (hlit > 286 || hdist > 30) goto done;
                memset(clens, 0, sizeof(clens));
                for (i = 0; i < (int)hclen; i++)
                    clens[cl_order[i]] = (u8)br_get(&br, 3);
                make_codes(clcodes, clens, 19);
                make_decode_tables(cl_tt, cl_chain, clcodes, clens, 7, 19);
                memset(all_lens, 0, sizeof(all_lens));
                idx = 0;
                while (idx < hlit + hdist) {
                    int sym = inflate_decode_sym(&br, cl_tt, cl_chain, clens, 7);
                    if (sym < 0) goto done;
                    if (sym < 16) {
                        if (idx >= hlit + hdist) goto done;
                        all_lens[idx++] = (u8)sym;
                    } else if (sym == 16) {
                        int rep, prev;
                        if (idx == 0) goto done;
                        prev = all_lens[idx - 1];
                        rep = 3 + (int)br_get(&br, 2);
                        while (rep-- > 0 && idx < hlit + hdist)
                            all_lens[idx++] = (u8)prev;
                    } else if (sym == 17) {
                        int rep = 3 + (int)br_get(&br, 3);
                        while (rep-- > 0 && idx < hlit + hdist)
                            all_lens[idx++] = 0;
                    } else if (sym == 18) {
                        int rep = 11 + (int)br_get(&br, 7);
                        while (rep-- > 0 && idx < hlit + hdist)
                            all_lens[idx++] = 0;
                    } else {
                        goto done;
                    }
                }
                memcpy(llens, all_lens, hlit);
                memset(llens + hlit, 0, 288 - hlit);
                memcpy(dlens, all_lens + hlit, hdist);
                memset(dlens + hdist, 0, 32 - hdist);
            }
            {
                u32 lcodes[288], dcodes[32];
                make_codes(lcodes, llens, 288);
                make_decode_tables(lit_tt, lit_chain, lcodes, llens,
                                   LLTTBITS, 288);
                make_codes(dcodes, dlens, 32);
                make_decode_tables(dist_tt, dist_chain, dcodes, dlens,
                                   DTTBITS, 32);
            }
            for (;;) {
                int sym = inflate_decode_sym(&br, lit_tt, lit_chain, llens,
                                             LLTTBITS);
                if (sym < 0) goto done;
                if (sym < 256) {
                    if (obl.len >= outsize) goto done;
                    if (!buf_put(&obl, (u8)sym)) goto done;
                } else if (sym == 256) {
                    break;
                } else if (sym <= 285) {
                    u32 len, dist;
                    int dsym, i;
                    len = len_base[sym - 257] +
                          (br_get(&br, len_extra[sym - 257]) & 0xFFFFu);
                    dsym = inflate_decode_sym(&br, dist_tt, dist_chain,
                                              dlens, DTTBITS);
                    if (dsym < 0 || dsym > 29) goto done;
                    dist = dist_base[dsym] + br_get(&br, dist_extra[dsym]);
                    if (dist == 0 || dist > obl.len) goto done;
                    if (obl.len + len > outsize) goto done;
                    for (i = 0; i < (int)len; i++) {
                        u8 ch = obl.data[obl.len - dist];
                        if (!buf_put(&obl, ch)) goto done;
                    }
                } else {
                    goto done;
                }
            }
        } else {
            goto done;
        }
        if (br.bitpos > inlen * 8 + 64) goto done;
    }
    if (obl.len != outsize) goto done;
    memcpy(out, obl.data, outsize);
    ok = 1;
done:
    buf_free(&obl);
    if (!ok) { free(out); out = NULL; }
    *outp = out;
    return ok;
}

static int is_zip_name(const char *path)
{
    const char *dot = strrchr(base_name(path), '.');
    if (!dot) return 0;
    return stricmp_win(dot, ".zip") == 0;
}

static int cmd_extract_zip(const char *path, Options *o)
{
    Buf file;
    const u8 *b;
    size_t sz, eocd_pos, cdpos;
    u32 entries, cdsize, cdoffset;
    u32 i;
    int errors = 0, matched = 0;
    FILE *lf = NULL;
    memset(&file, 0, sizeof(file));
    if (!read_file_all(path, &file)) return -999;
    b = file.data; sz = file.len;
    if (sz < 22) { buf_free(&file); return -999; }
    /* find end of central directory signature */
    eocd_pos = (size_t)-1;
    {
        size_t lim = sz > 65557 ? sz - 65557 : 0;
        size_t p;
        for (p = sz - 22; ; p--) {
            if (rd32(b + p) == 0x06054B50u) { eocd_pos = p; break; }
            if (p <= lim) break;
            if (p == 0) break;
        }
    }
    if (eocd_pos == (size_t)-1) { buf_free(&file); return -999; }
    entries = rd16(b + eocd_pos + 10);
    cdsize = rd32(b + eocd_pos + 12);
    cdoffset = rd32(b + eocd_pos + 16);
    if ((size_t)cdoffset + cdsize > sz) { buf_free(&file); return -1; }
    printf("Searching archive \"%s\"\n", path);
    if (o->listfile_set || o->list_stdout)
        lf = o->listfile_set ? fopen(o->listfile, "wb") : stdout;
    cdpos = cdoffset;
    for (i = 0; i < entries; i++) {
        u16 verNeed, flags, method, mtime, mdate, namelen, extralen, commlen;
        u32 crc, csize, usize, localoff;
        char name[MAX_PATH_LEN];
        char dest[MAX_PATH_LEN * 2];
        u32 packed;
        if (cdpos + 46 > sz || rd32(b + cdpos) != 0x02014B50u) {
            fprintf(stderr, "Archive directory is damaged.\n");
            errors++;
            break;
        }
        verNeed = rd16(b + cdpos + 6);
        flags = rd16(b + cdpos + 8);
        method = rd16(b + cdpos + 10);
        mtime = rd16(b + cdpos + 12);
        mdate = rd16(b + cdpos + 14);
        crc = rd32(b + cdpos + 16);
        csize = rd32(b + cdpos + 20);
        usize = rd32(b + cdpos + 24);
        namelen = rd16(b + cdpos + 28);
        extralen = rd16(b + cdpos + 30);
        commlen = rd16(b + cdpos + 32);
        localoff = rd32(b + cdpos + 42);
        if (cdpos + 46 + namelen + extralen + commlen > sz) {
            fprintf(stderr, "Archive directory is damaged.\n");
            errors++;
            break;
        }
        {
            size_t nl = namelen;
            if (nl >= sizeof(name)) nl = sizeof(name) - 1;
            memcpy(name, b + cdpos + 46, nl);
            name[nl] = 0;
            normalize_slashes(name);
        }
        cdpos += 46 + namelen + extralen + commlen;
        if (name[0] && name[strlen(name) - 1] == '\\') {
            /* directory entry */
            if (!o->p_nopath && !o->listfile_set && !o->list_stdout) {
                const char *nm = name;
                dest[0] = 0;
                if (o->outpath_set) strcpy(dest, o->outpath);
                strncat(dest, nm, sizeof(dest) - strlen(dest) - 1);
                make_parent_dirs(dest);
                make_dir_one(dest);
            }
            continue;
        }
        packed = ((u32)mdate << 16) | mtime;
        if (!is_included(o, name) || is_excluded(o, name)) continue;
        if (o->date_from_set && packed < o->date_from) continue;
        if (o->date_to_set && packed >= o->date_to) continue;
        matched++;
        if (lf) {
            fprintf(lf, "%s\r\n", name);
            continue;
        }
        {
            const char *nm = name;
            if (o->p_nopath) nm = base_name(nm);
            dest[0] = 0;
            if (o->p_trunc_set) {
                size_t tl = strlen(o->p_trunc);
                if (tl && _strnicmp(nm, o->p_trunc, tl) == 0) {
                    nm += tl;
                    while (*nm == '\\' || *nm == '/') nm++;
                }
            }
            if (o->outpath_set) {
                size_t l;
                strncpy(dest, o->outpath, sizeof(dest) - 1);
                dest[sizeof(dest) - 1] = 0;
                l = strlen(dest);
                if (l && dest[l - 1] != '\\' && dest[l - 1] != '/') {
                    dest[l] = PATHSEP; dest[l + 1] = 0;
                }
            }
            strncat(dest, nm, sizeof(dest) - strlen(dest) - 1);
        }
        {
            FILE *tf = fopen(dest, "rb");
            if (tf) {
                fclose(tf);
                if (!o->yes) {
                    char ans[64];
                    printf("File \"%s\" already exists. Overwrite (%s)? ",
                           dest, "Yes/No/All/nOne/Rename");
                    fflush(stdout);
                    if (!fgets(ans, sizeof(ans), stdin)) continue;
                    if (tolower((unsigned char)ans[0]) != 'y' &&
                        tolower((unsigned char)ans[0]) != 'a') continue;
                }
            }
        }
        if (verNeed > 20) {
            fprintf(stderr, "Cannot extract \"%s\" - PKZIP format version greater than 2.0.\n", dest);
            errors++;
            continue;
        }
        if (flags & 1) {
            fprintf(stderr, "Cannot extract \"%s\" - ZIP decryption not supported.\n", dest);
            errors++;
            continue;
        }
        {
            size_t doff;
            u16 lnamelen, lextralen;
            u8 *data = NULL;
            if ((size_t)localoff + 30 > sz || rd32(b + localoff) != 0x04034B50u) {
                errors++;
                continue;
            }
            lnamelen = rd16(b + localoff + 26);
            lextralen = rd16(b + localoff + 28);
            doff = (size_t)localoff + 30 + lnamelen + lextralen;
            if (doff + csize > sz) { errors++; continue; }
            if (method == 0) {
                data = (u8 *)malloc(usize ? usize : 1);
                if (!data) { errors++; continue; }
                if (csize >= usize) memcpy(data, b + doff, usize);
                else memset(data, 0, usize);
            } else if (method == 8) {
                if (!inflate_data(b + doff, csize, &data, usize)) {
                    errors++;
                    continue;
                }
            } else {
                fprintf(stderr, "Cannot extract \"%s\" - Shrink and Reduce not supported.\n", dest);
                errors++;
                continue;
            }
            if (!write_output_file(dest, data, usize)) {
                fprintf(stderr, "Cannot create \"%s\"\n", dest);
                free(data);
                break;
            }
            {
                DirEntry de;
                memset(&de, 0, sizeof(de));
                de.mdate = mdate; de.mtime = mtime;
                de.attrib = 0x20;
                set_file_time_attrib(dest, &de);
            }
            if (crc32_buf(data, usize) != crc) {
                fprintf(stderr, "File fails error check.\n");
                errors++;
            }
            free(data);
            if (method == 8) printf("Inflating %s\n", dest);
            else if (method == 0) printf("Extracting %s\n", dest);
        }
    }
    if (lf && o->listfile_set) fclose(lf);
    if (!matched) {
        printf("No matching files found.\n");
        buf_free(&file);
        return 3;
    }
    if (errors) {
        printf("%d file%s ha%s errors.\n", errors, errors == 1 ? "" : "s",
               errors == 1 ? "s" : "ve");
        buf_free(&file);
        return 5;
    }
    buf_free(&file);
    return 0;
}

/* load all files of an archive into an OutList, decoding their contents */
static int archive_to_outlist(Archive *ar, OutList *out)
{
    u32 i;
    for (i = 0; i < ar->nentries; i++) {
        DirEntry *de = &ar->entries[i];
        u8 *data = NULL;
        u32 len = 0;
        DirEntry copy = *de;
        if (!(copy.flags & DFLAG_DIR)) {
            int r;
            copy.flags = (u8)(copy.flags & ~(DFLAG_E8SHORT | DFLAG_E8LONG));
            r = decode_entry_data(ar, de, &data, &len);
            if (r < 0) return r;
        }
        if (!out_list_add(out, &copy, data, len)) {
            if (data) free(data);
            return EIMP_OUTOFMEMORY;
        }
    }
    return 0;
}

static int write_archive_file(const char *path, const Buf *b)
{
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    if (b->len && fwrite(b->data, 1, b->len, f) != b->len) {
        fclose(f); return 0;
    }
    if (fclose(f) != 0) return 0;
    return 1;
}

static int write_archive_output(const char *path, const Buf *b, Options *o)
{
    u32 volsize, cap, tail, nvol, d, mvsig;
    u8 hdr[IMP_HEADER_SIZE];
    if (!o->volume_mode || o->volume_size == 0 || b->len <= o->volume_size)
        return write_archive_file(path, b);
    volsize = o->volume_size;
    if (volsize <= IMP_HEADER_SIZE + 1u) volsize = IMP_HEADER_SIZE + 2u;
    cap = volsize - IMP_HEADER_SIZE;
    tail = (u32)(b->len - IMP_HEADER_SIZE);
    nvol = (tail + cap - 1u) / cap;
    if (nvol < 1u) nvol = 1u;
    if (nvol > 999u) {
        printf("Limit of 999 volumes exceeded.\n");
        return 0;
    }
#ifdef _WIN32
    mvsig = (u32)(GetTickCount() >> 5);
#else
    mvsig = (u32)time(NULL);
#endif
    mvsig &= 0xFFFFu;
    if (!mvsig) mvsig = 1;
    for (d = 0; d + 1u < nvol; d++) {
        char vp[MAX_PATH_LEN];
        Buf vb;
        size_t off = IMP_HEADER_SIZE + (size_t)d * cap;
        size_t len = cap;
        memset(&vb, 0, sizeof(vb));
        memset(hdr, 0, sizeof(hdr));
        wr32(hdr, IMP_SIG);
        wr16(hdr + 28, (u16)mvsig);
        wr16(hdr + 30, (u16)d);
        wr16(hdr + 38, HFLAG_MULTIVOL);
        wr16(hdr + 40, crc16_buf(hdr, IMP_HEADER_SIZE));
        if (!buf_append(&vb, hdr, IMP_HEADER_SIZE) ||
            !buf_append(&vb, b->data + off, len)) {
            buf_free(&vb);
            return 0;
        }
        archive_volume_path(path, d + 1u, vp);
        if (!write_archive_file(vp, &vb)) { buf_free(&vb); return 0; }
        buf_free(&vb);
    }
    {
        size_t last_start = (size_t)(nvol - 1u) * cap;
        size_t rem = (size_t)tail - last_start;
        Buf lb;
        u32 olddir, oldcm, oldec, oldflags;
        memset(&lb, 0, sizeof(lb));
        if (!buf_append(&lb, b->data, IMP_HEADER_SIZE) ||
            !buf_append(&lb, b->data + IMP_HEADER_SIZE + last_start, rem)) {
            buf_free(&lb);
            return 0;
        }
        olddir = rd32(lb.data + 4);
        oldec = rd32(lb.data + 12);
        oldcm = rd32(lb.data + 16);
        oldflags = rd16(lb.data + 38);
        if (olddir >= last_start) wr32(lb.data + 4, olddir - (u32)last_start);
        if (oldec >= last_start) wr32(lb.data + 12, oldec - (u32)last_start);
        if (oldcm >= last_start) wr32(lb.data + 16, oldcm - (u32)last_start);
        wr32(lb.data + 20, (u32)lb.len);
        wr16(lb.data + 28, (u16)mvsig);
        wr16(lb.data + 30, (u16)(nvol - 1u));
        wr16(lb.data + 32, (u16)(nvol - 1u));
        wr16(lb.data + 38, (u16)((oldflags & ~(HFLAG_MULTIVOL | HFLAG_LASTVOL)) |
                                 HFLAG_MULTIVOL | HFLAG_LASTVOL));
        wr16(lb.data + 40, 0);
        wr16(lb.data + 40, crc16_buf(lb.data, IMP_HEADER_SIZE));
        if (!write_archive_file(path, &lb)) { buf_free(&lb); return 0; }
        buf_free(&lb);
    }
    return 1;
}

static int cmd_delete(Archive *ar, Options *o)
{
    OutList list;
    u32 i;
    int delcount = 0;
    Buf out;
    int r;
    memset(&list, 0, sizeof(list));
    if (ar->flags & HFLAG_MULTIVOL) {
        printf("Updating archive \"%s\"\n", o->archive_path);
        fprintf(stderr, "Error #51: Modification of multiple volume archives currently not supported.\n");
        return 2;
    }
    r = archive_to_outlist(ar, &list);
    if (r < 0) { out_list_free(&list); print_error_code(r, o->archive_path, ""); return 1; }
    printf("Updating archive \"%s\"\n", o->archive_path);
    for (i = 0; i < list.count; i++) {
        DirEntry *de = &list.items[i].de;
        int match;
        u32 packed;
        if (de->flags & DFLAG_DIR) match = 0;
        else match = is_included(o, de->name) && !is_excluded(o, de->name);
        if (match) {
            packed = ((u32)de->mdate << 16) | de->mtime;
            if (o->date_from_set && packed < o->date_from) match = 0;
            if (o->date_to_set && packed >= o->date_to) match = 0;
        }
        if (match) {
            if (o->listfile_set || o->list_stdout) {
                FILE *lf = o->listfile_set ? fopen(o->listfile, "wb") : stdout;
                if (lf) {
                    u32 k;
                    for (k = 0; k < list.count; k++) {
                        DirEntry *d2 = &list.items[k].de;
                        u32 pk;
                        if (d2->flags & DFLAG_DIR) continue;
                        if (!is_included(o, d2->name) || is_excluded(o, d2->name)) continue;
                        pk = ((u32)d2->mdate << 16) | d2->mtime;
                        if (o->date_from_set && pk < o->date_from) continue;
                        if (o->date_to_set && pk >= o->date_to) continue;
                        fprintf(lf, "%s\r\n", d2->name);
                    }
                    if (o->listfile_set) fclose(lf);
                }
                out_list_free(&list);
                return 0;
            }
            if (!ask_file_query("Delete", de->name, o)) continue;
            printf("Deleting %s\n", de->name);
            if (list.items[i].data) free(list.items[i].data);
            list.items[i].data = NULL;
            delcount++;
            /* shift left */
            memmove(&list.items[i], &list.items[i + 1],
                    (list.count - i - 1) * sizeof(OutEntry));
            list.count--;
            i--;
        }
    }
    if (!delcount) {
        printf("No matching files found.\n");
        out_list_free(&list);
        return 3;
    }
    if (!build_archive(&list, o, ar->has_archcomment ? ar->archcomment : NULL,
                       ar->archcomment_len, &out)) {
        out_list_free(&list);
        return RET_OUTOFMEMORY;
    }
    if (!write_archive_output(o->archive_path, &out, o)) {
        fprintf(stderr, "Cannot write \"%s\"\n", o->archive_path);
        buf_free(&out); out_list_free(&list);
        return RET_IO;
    }
    print_total_summary(&list, &out);
    buf_free(&out);
    out_list_free(&list);
    return 0;
}

static int cmd_join(Archive *ar, Options *o)
{
    char cur[MAX_PATH_LEN], full[MAX_PATH_LEN], *slash;
    char dest[MAX_PATH_LEN];
    Buf out;
    u8 hdr[IMP_HEADER_SIZE];
#ifdef _WIN32
    GetCurrentDirectoryA(MAX_PATH_LEN, cur);
    if (GetFullPathNameA(o->archive_path, MAX_PATH_LEN, full, NULL)) {
        normalize_slashes(cur);
        normalize_slashes(full);
        slash = strrchr(full, '\\');
        if (slash) *slash = 0;
        if (stricmp_win(cur, full) == 0) {
            fprintf(stderr, "Error #54: Destination (current) directory same as source directory.\n");
            return 2;
        }
    }
#endif
    printf("Joining archive \"%s\"\n", o->archive_path);
    if (!(ar->flags & HFLAG_MULTIVOL)) {
        printf("\"%s\" is not a multiple-volume archive.\n", o->archive_path);
        return 0;
    }
    strncpy(dest, base_name(o->archive_path), MAX_PATH_LEN - 1);
    dest[MAX_PATH_LEN - 1] = 0;
    if (!o->yes) {
        FILE *tf = fopen(dest, "rb");
        if (tf) {
            char ans[64];
            fclose(tf);
            printf("File \"%s\" already exists. Overwrite (%s)? ",
                   dest, "Yes/No/All/Rename");
            fflush(stdout);
            if (!fgets(ans, sizeof(ans), stdin) ||
                (tolower((unsigned char)ans[0]) != 'y' &&
                 tolower((unsigned char)ans[0]) != 'a'))
                return 0;
        }
    }
    memset(&out, 0, sizeof(out));
    if (!buf_append(&out, ar->data, ar->size)) return RET_OUTOFMEMORY;
    memcpy(hdr, out.data, IMP_HEADER_SIZE);
    wr32(hdr + 4, ar->diroffset);
    wr32(hdr + 12, ar->ecoffset);
    wr32(hdr + 16, ar->cmoffset);
    wr32(hdr + 20, ar->length);
    wr32(hdr + 24, ar->csize);
    wr16(hdr + 28, 0);
    wr16(hdr + 30, 0);
    wr16(hdr + 32, 0);
    wr16(hdr + 34, 0);
    wr16(hdr + 36, 0);
    wr16(hdr + 38, 0);
    wr16(hdr + 40, 0);
    wr16(hdr + 40, crc16_buf(hdr, IMP_HEADER_SIZE));
    memcpy(out.data, hdr, IMP_HEADER_SIZE);
    if (!write_archive_file(dest, &out)) {
        fprintf(stderr, "Cannot create \"%s\"\n", dest);
        buf_free(&out);
        return RET_IO;
    }
    buf_free(&out);
    return 0;
}

static int cmd_rebuild(Archive *ar, Options *o)
{
    OutList list;
    Buf out;
    int r;
    memset(&list, 0, sizeof(list));
    printf("Rebuilding archive \"%s\"\n", o->archive_path);
    if (ar->flags & HFLAG_MULTIVOL) {
        fprintf(stderr, "Error #52: Rebuilding of multiple volume archives currently not supported.\n");
        return 2;
    }
    r = archive_to_outlist(ar, &list);
    if (r < 0) { out_list_free(&list); print_error_code(r, o->archive_path, ""); return 1; }
    if (!build_archive(&list, o, ar->has_archcomment ? ar->archcomment : NULL,
                       ar->archcomment_len, &out)) {
        out_list_free(&list);
        return RET_OUTOFMEMORY;
    }
    if (!write_archive_output(o->archive_path, &out, o)) {
        fprintf(stderr, "Cannot write \"%s\"\n", o->archive_path);
        buf_free(&out); out_list_free(&list);
        return RET_IO;
    }
    buf_free(&out);
    out_list_free(&list);
    return 0;
}

static int read_comment_file(const char *path, char *buf, int maxlen)
{
    Buf b;
    int n;
    memset(&b, 0, sizeof(b));
    if (!read_file_all(path, &b)) return -1;
    n = (int)b.len;
    if (n > maxlen - 2) n = maxlen - 2;
    memcpy(buf, b.data, n);
    if (n > 0 && buf[n - 1] != '\n') {
        buf[n++] = '\r';
        buf[n++] = '\n';
    }
    buf[n] = 0;
    buf_free(&b);
    return n;
}

static int prompt_comment(char *buf, int maxlen)
{
    int len = 0;
    char line[512];
    printf("Enter archive comment (press Enter on an empty line to finish)\n");
    while (len < maxlen - 2) {
        printf(":");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        if (line[0] == '\n' || line[0] == '\r' || line[0] == 0) break;
        {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r'))
                line[--l] = 0;
            if (len + (int)l + 2 >= maxlen) l = (size_t)(maxlen - 2 - len);
            memcpy(buf + len, line, l);
            len += (int)l;
            buf[len++] = '\r';
            buf[len++] = '\n';
        }
    }
    buf[len] = 0;
    return len;
}

static int cmd_comment(Archive *ar, Options *o)
{
    OutList list;
    Buf out;
    char newcomment[4096];
    int newlen = 0;
    int comment_changed = 0;
    int r;
    memset(&list, 0, sizeof(list));
    printf("Updating archive \"%s\"\n", o->archive_path);
    if (ar->flags & HFLAG_MULTIVOL) {
        fprintf(stderr, "Error #51: Modification of multiple volume archives currently not supported.\n");
        return 2;
    }
    if (ar->has_archcomment && ar->archcomment_len > 0) {
        memcpy(newcomment, ar->archcomment, ar->archcomment_len);
        newlen = ar->archcomment_len;
    }
    if (o->arch_comment_mode == 3) {
        newlen = 0;
        comment_changed = 1;
    } else if (o->arch_comment_mode == 2) {
        int n = read_comment_file(o->arch_comment_file, newcomment, 4096);
        if (n < 0) {
            fprintf(stderr, "Cannot open \"%s\"\n", o->arch_comment_file);
            return RET_IO;
        }
        newlen = n;
        comment_changed = 1;
    } else if (o->arch_comment_mode == 1) {
        newlen = prompt_comment(newcomment, 4096);
        comment_changed = 1;
    } else if (!o->arch_comment_mode) {
        /* Original enters archive comment editor for command c */
        newlen = prompt_comment(newcomment, 4096);
        comment_changed = 1;
    }
    r = archive_to_outlist(ar, &list);
    if (r < 0) { out_list_free(&list); print_error_code(r, o->archive_path, ""); return 1; }
    /* file comments mode */
    if (o->comment_mode) {
        u32 i;
        for (i = 0; i < list.count; i++) {
            DirEntry *de = &list.items[i].de;
            if (de->flags & DFLAG_DIR) continue;
            if (!is_included(o, de->name) || is_excluded(o, de->name)) continue;
            if (o->comment_mode == 3 || o->comment_mode == 1 ||
                (o->comment_mode == 2 && de->esize)) {
                char cmt[100];
                printf("Edit comment for \"%s\" (Ctrl-X to clear, Enter to finish):\n",
                       de->name);
                fflush(stdout);
                if (!fgets(cmt, sizeof(cmt), stdin)) cmt[0] = 0;
                {
                    size_t l = strlen(cmt);
                    while (l > 0 && (cmt[l - 1] == '\n' || cmt[l - 1] == '\r'))
                        cmt[--l] = 0;
                    if (l > MAX_FILECOMMENT) l = MAX_FILECOMMENT;
                    memcpy(de->comment, cmt, l);
                    de->comment[l] = 0;
                }
            }
        }
    }
    if (!build_archive(&list, o, comment_changed ? newcomment : NULL,
                       comment_changed ? newlen : 0, &out)) {
        out_list_free(&list);
        return RET_OUTOFMEMORY;
    }
    if (!write_archive_output(o->archive_path, &out, o)) {
        fprintf(stderr, "Cannot write \"%s\"\n", o->archive_path);
        buf_free(&out); out_list_free(&list);
        return RET_IO;
    }
    buf_free(&out);
    out_list_free(&list);
    return 0;
}

static u32 recovery_block_size(u32 oldsize)
{
    u32 v9 = oldsize / 80u;
    u32 i;
    if (v9 >= 768u) {
        if (v9 < 65536u) {
            i = 2048u;
            while (i < v9) i <<= 1;
            if (v9 < i - (i >> 2)) i >>= 1;
        } else {
            i = 65536u;
        }
    } else {
        i = 512u;
    }
    return i;
}

static int add_recovery_data(const char *path, Archive *ar)
{
    Buf b;
    FILE *f;
    size_t exe_off;
    u32 oldlen, block_size, group_sectors, num_sectors;
    u32 i;
    u8 *parity = NULL;
    u8 *crcs = NULL;
    u8 *rec = NULL;
    size_t rec_len;
    memset(&b, 0, sizeof(b));
    if (!read_file_all(path, &b)) return 0;
    exe_off = ar->exe_off;
    if (b.len < exe_off + IMP_HEADER_SIZE) { buf_free(&b); return 0; }
    oldlen = (u32)(b.len - exe_off);
    block_size = recovery_block_size(oldlen);
    group_sectors = block_size / 512u;
    if (!group_sectors) group_sectors = 1;
    num_sectors = (oldlen + 511u) >> 9;
    parity = (u8 *)calloc(block_size, 1);
    crcs = (u8 *)malloc((size_t)num_sectors * 2);
    rec_len = 16 + block_size + (size_t)num_sectors * 2;
    rec = (u8 *)malloc(rec_len);
    if (!parity || !crcs || !rec) {
        free(parity); free(crcs); free(rec); buf_free(&b);
        return 0;
    }
    /* update header first, then compute parity over the updated archive */
    wr32(b.data + exe_off + 12, oldlen);
    wr32(b.data + exe_off + 20, (u32)(oldlen + rec_len));
    wr16(b.data + exe_off + 40, 0);
    wr16(b.data + exe_off + 40, crc16_buf(b.data + exe_off, IMP_HEADER_SIZE));
    for (i = 0; i < oldlen; i++)
        parity[i % block_size] ^= b.data[exe_off + i];
    for (i = 0; i < num_sectors; i++) {
        u32 off = i * 512u;
        u32 len = oldlen - off;
        u16 c;
        if (len > 512u) len = 512u;
        c = crc16_buf(b.data + exe_off + off, len);
        wr16(crcs + (size_t)i * 2, c);
    }
    memset(rec, 0, rec_len);
    memcpy(rec, "IMPEC\0", 6);
    wr32(rec + 8, group_sectors);
    wr32(rec + 12, num_sectors);
    memcpy(rec + 16, parity, block_size);
    memcpy(rec + 16 + block_size, crcs, (size_t)num_sectors * 2);
    if (!buf_append(&b, rec, rec_len)) {
        free(parity); free(crcs); free(rec); buf_free(&b);
        return 0;
    }
    f = fopen(path, "wb");
    if (!f) { free(parity); free(crcs); free(rec); buf_free(&b); return 0; }
    fwrite(b.data, 1, b.len, f);
    fclose(f);
    free(parity); free(crcs); free(rec); buf_free(&b);
    return 1;
}

static int repair_recovery_data(const char *path, Archive *ar, Options *o)
{
    Buf b, out;
    const u8 *base;
    const u8 *rec;
    size_t exe_off, rec_off;
    u32 oldlen, group_sectors, num_sectors, block_size;
    size_t rec_len;
    u32 s;
    int *bad = NULL;
    int badcount = 0, repaired = 0, unrepairable = 0;
    char target[MAX_PATH_LEN];
    const char *dot;
    FILE *f;

    memset(&b, 0, sizeof(b));
    memset(&out, 0, sizeof(out));
    if (!read_file_all(path, &b)) return RET_IO;
    exe_off = ar->exe_off;
    oldlen = ar->ecoffset;
    rec_off = exe_off + oldlen;
    if (rec_off + 16 > b.len) { buf_free(&b); return RET_DAMAGED; }
    base = b.data + exe_off;
    rec = b.data + rec_off;
    if (memcmp(rec, "IMPEC\0", 6) != 0) {
        fprintf(stderr, "Error recovery data damaged. Archive is not repairable.\n");
        buf_free(&b);
        return RET_DAMAGED;
    }
    group_sectors = rd32(rec + 8);
    num_sectors = rd32(rec + 12);
    if (!group_sectors || group_sectors > 128 ||
        num_sectors > (oldlen + 511u) / 512u) {
        fprintf(stderr, "Error recovery data damaged. Archive is not repairable.\n");
        buf_free(&b);
        return RET_DAMAGED;
    }
    block_size = group_sectors * 512u;
    rec_len = 16 + block_size + (size_t)num_sectors * 2;
    if (rec_off + rec_len > b.len) {
        fprintf(stderr, "Error recovery data damaged. Archive is not repairable.\n");
        buf_free(&b);
        return RET_DAMAGED;
    }
    bad = (int *)malloc((size_t)num_sectors * sizeof(int));
    if (!bad) { buf_free(&b); return RET_OUTOFMEMORY; }
    for (s = 0; s < num_sectors; s++) bad[s] = 0;
    for (s = 0; s < num_sectors; s++) {
        u32 off = s * 512u;
        u32 len = oldlen - off;
        u16 c;
        if (len > 512u) len = 512u;
        c = crc16_buf(base + off, len);
        if (c != rd16(rec + 16 + block_size + (size_t)s * 2))
            bad[s] = 1;
    }
    for (s = 0; s < num_sectors; s++) if (bad[s]) badcount++;
    /* determine output archive name: recover + extension in current directory */
    dot = strrchr(base_name(path), '.');
    if (dot && strlen(dot) < 16) {
        strcpy(target, "recover");
        strncat(target, dot, sizeof(target) - strlen(target) - 1);
    } else {
        strcpy(target, "recover.imp");
    }
    printf("Creating archive \"%s\"\n", target);
    if (!badcount) {
        printf("No damaged sectors found.\n");
        free(bad); buf_free(&b);
        return 0;
    }
    if (!buf_append(&out, b.data, b.len)) { free(bad); buf_free(&b); return RET_OUTOFMEMORY; }
    {
        u32 *group_bad = (u32 *)malloc((size_t)group_sectors * sizeof(u32));
        u32 g;
        if (!group_bad) { free(bad); buf_free(&out); buf_free(&b); return RET_OUTOFMEMORY; }
        for (g = 0; g < group_sectors; g++) group_bad[g] = 0;
        for (s = 0; s < num_sectors; s++) {
            if (bad[s]) group_bad[s % group_sectors]++;
        }
        for (s = 0; s < num_sectors; s++) {
            u32 r, len;
            u32 g2;
            if (!bad[s]) continue;
            g2 = s % group_sectors;
            if (group_bad[g2] > 1) {
                unrepairable++;
                continue;
            }
            len = oldlen - s * 512u;
            if (len > 512u) len = 512u;
            for (r = 0; r < len; r++) {
                u8 val = rec[16 + g2 * 512u + r];
                u32 t;
                for (t = 0; t < num_sectors; t++) {
                    u32 tl;
                    if (t == s || (t % group_sectors) != g2) continue;
                    tl = oldlen - t * 512u;
                    if (tl > 512u) tl = 512u;
                    if (r < tl)
                        val ^= out.data[exe_off + t * 512u + r];
                }
                out.data[exe_off + s * 512u + r] = val;
            }
            repaired++;
        }
        free(group_bad);
    }
    if (!o->yes) {
        FILE *tf = fopen(target, "rb");
        if (tf) {
            char ans[64];
            fclose(tf);
            printf("File \"%s\" already exists. Overwrite (%s)? ",
                   target, "Yes/No/All/Rename");
            fflush(stdout);
            if (!fgets(ans, sizeof(ans), stdin) ||
                (tolower((unsigned char)ans[0]) != 'y' &&
                 tolower((unsigned char)ans[0]) != 'a')) {
                free(bad); buf_free(&out); buf_free(&b);
                return 0;
            }
        }
    }
    f = fopen(target, "wb");
    if (!f) {
        fprintf(stderr, "Cannot create \"%s\"\n", target);
        free(bad); buf_free(&out); buf_free(&b);
        return RET_IO;
    }
    fwrite(out.data, 1, out.len, f);
    fclose(f);
    if (!unrepairable) {
        printf("%d damaged sector%s found and repaired.\n", badcount,
               badcount == 1 ? "" : "s");
    } else {
        printf("%d damaged sector%s found\n", badcount,
               badcount == 1 ? "" : "s");
        if (repaired)
            printf("%d sector%s repaired.\n", repaired,
                   repaired == 1 ? "" : "s");
        printf("%d sector%s not repairable.\n", unrepairable,
               unrepairable == 1 ? "" : "s");
    }
    free(bad);
    buf_free(&out);
    buf_free(&b);
    return 0;
}

static int remove_recovery_data(const char *path)
{
    Buf b;
    FILE *f;
    u32 ecoff;
    size_t cut;
    memset(&b, 0, sizeof(b));
    if (!read_file_all(path, &b)) return 0;
    if (b.len < IMP_HEADER_SIZE) { buf_free(&b); return 0; }
    ecoff = rd32(b.data + 12);
    if (!ecoff) { buf_free(&b); return -1; }
    cut = (size_t)ecoff;
    if (cut > b.len) cut = b.len;
    b.len = cut;
    wr32(b.data + 12, 0);
    wr32(b.data + 20, (u32)b.len);
    wr16(b.data + 40, 0);
    wr16(b.data + 40, crc16_buf(b.data, IMP_HEADER_SIZE));
    f = fopen(path, "wb");
    if (!f) { buf_free(&b); return 0; }
    fwrite(b.data, 1, b.len, f);
    fclose(f);
    buf_free(&b);
    return 1;
}

static int try_repair_without_header(const char *path, Options *o)
{
    Buf b;
    size_t p;
    int found = -1;
    Archive fake;
    memset(&b, 0, sizeof(b));
    if (!read_file_all(path, &b)) return -1;
    if (b.len < 16) { buf_free(&b); return -1; }
    for (p = b.len - 16; ; p--) {
        if (p + 16 <= b.len && memcmp(b.data + p, "IMPEC\0", 6) == 0) {
            u32 g = rd32(b.data + p + 8);
            u32 n = rd32(b.data + p + 12);
            if (g > 0 && g <= 128 && n > 0) {
                size_t rec_len = 16 + (size_t)g * 512u + (size_t)n * 2u;
                if (p + rec_len <= b.len) { found = (int)p; break; }
            }
        }
        if (p == 0) break;
    }
    buf_free(&b);
    if (found < 0) return -1;
    memset(&fake, 0, sizeof(fake));
    fake.exe_off = 0;
    fake.ecoffset = (u32)found;
    printf("Recovering archive \"%s\"\n", path);
    return repair_recovery_data(path, &fake, o);
}

static int cmd_recovery(Archive *ar, Options *o)
{
    if (o->recovery) {
        if (ar->ecoffset) {
            printf("Archive \"%s\" already has error recovery data.\n",
                   o->archive_path);
            return 0;
        }
        printf("Adding error recovery data to \"%s\"\n", o->archive_path);
        if (!add_recovery_data(o->archive_path, ar)) return RET_IO;
        return 0;
    }
    if (o->delete_after) {
        if (!ar->ecoffset) {
            fprintf(stderr, "Error #38: Archive \"%s\" contains no error recovery data.\n",
                    o->archive_path);
            return 2;
        }
        printf("Removing error recovery data from \"%s\"\n", o->archive_path);
        if (remove_recovery_data(o->archive_path) < 0) return RET_IO;
        return 0;
    }
    if (!ar->ecoffset) {
        fprintf(stderr, "Error #38: Archive \"%s\" contains no error recovery data.\n",
                o->archive_path);
        return 2;
    }
    printf("Recovering archive \"%s\"\n", o->archive_path);
    return repair_recovery_data(o->archive_path, ar, o);
}

/* add / update / freshen */
static int cmd_add(Archive *ar, Options *o, int archive_exists,
                   char **args, int nargs)
{
    OutList list;
    SrcList srcs;
    u32 i;
    int created = !archive_exists;
    char archcomment[4096];
    int archcomment_len = 0;
    int have_comment = 0;
    int r;
    Buf out;
    int processed = 0;
    int nfound = 0;
    char *procflags = NULL;

    memset(&list, 0, sizeof(list));
    memset(&srcs, 0, sizeof(srcs));
    if (archive_exists && ar->has_archcomment) {
        memcpy(archcomment, ar->archcomment, ar->archcomment_len);
        archcomment_len = ar->archcomment_len;
        have_comment = 1;
    }
    if (o->arch_comment_mode == 3) {
        archcomment_len = 0;
        have_comment = 1;
    } else if (o->arch_comment_mode == 2) {
        int n = read_comment_file(o->arch_comment_file, archcomment, 4096);
        if (n < 0) {
            fprintf(stderr, "Cannot open \"%s\"\n", o->arch_comment_file);
            return RET_IO;
        }
        archcomment_len = n; have_comment = 1;
    } else if (o->arch_comment_mode == 1) {
        archcomment_len = prompt_comment(archcomment, 4096);
        have_comment = 1;
    }

    if (archive_exists) {
        printf("Updating archive \"%s\"\n", o->archive_path);
        if (ar->flags & HFLAG_BLOWFISH) {
            fprintf(stderr, "Deciphering not supported in this version of IMP.\n");
            return RET_OPENERR;
        }
        if (ar->flags & HFLAG_MULTIVOL) {
            fprintf(stderr, "Error #51: Modification of multiple volume archives currently not supported.\n");
            return 2;
        }
        r = archive_to_outlist(ar, &list);
        if (r < 0) { out_list_free(&list); print_error_code(r, o->archive_path, ""); return 1; }
    }

    if (nargs == 0) {
        static char *star[1];
        star[0] = "*";
        collect_sources(star, 1, o, &srcs);
    } else {
        collect_sources(args, nargs, o, &srcs);
    }
    nfound = (int)srcs.count;
    printf("Searching for files, total found:%6ld\n", (long)nfound);
    if (created && srcs.count == 0) {
        printf("No matching files found.\n");
        src_list_free(&srcs);
        out_list_free(&list);
        return 3;
    }
    if (o->listfile_set || o->list_stdout) {
        FILE *lf = o->listfile_set ? fopen(o->listfile, "wb") : stdout;
        if (lf) {
            for (i = 0; i < srcs.count; i++)
                fprintf(lf, "%s\r\n", srcs.items[i].stored);
            if (o->listfile_set) fclose(lf);
        }
        src_list_free(&srcs);
        out_list_free(&list);
        return 0;
    }
    if (created) printf("Creating archive \"%s\"\n", o->archive_path);
    procflags = (char *)calloc(srcs.count ? srcs.count : 1, 1);
    if (!procflags) { src_list_free(&srcs); out_list_free(&list); return RET_OUTOFMEMORY; }

    if (srcs.count == 0 && !archive_exists) {
        printf("No matching files found.\n");
        src_list_free(&srcs);
        out_list_free(&list);
        return 3;
    }

    for (i = 0; i < srcs.count; i++) {
        SrcFile *sf = &srcs.items[i];
        int found = -1;
        u32 j;
        Buf filebuf;
        DirEntry nde;
        int do_add = 0, do_update = 0;
        for (j = 0; j < list.count; j++) {
            if (list.items[j].de.flags & DFLAG_DIR) continue;
            if (stricmp_win(list.items[j].de.name, sf->stored) == 0) {
                found = (int)j;
                break;
            }
        }
        if (found >= 0) {
            if (o->new_only) continue;
            if (o->command == 0) do_update = 1;
            else if (o->command == 1 || o->command == 2) {
                if (src_compare_dates(&sf->fi, &list.items[found].de))
                    do_update = 1;
            }
        } else {
            if (o->command == 1) continue; /* freshen doesn't add new */
            do_add = 1;
        }
        if (!do_add && !do_update) continue;
        if (!ask_file_query(do_add ? "Add" : "Update", sf->stored, o))
            continue;
        memset(&filebuf, 0, sizeof(filebuf));
        if (!read_file_all(sf->name, &filebuf)) {
            fprintf(stderr, "Cannot read \"%s\"\n", sf->name);
            buf_free(&filebuf);
            continue;
        }
        init_de_from_fi(&nde, sf->stored, &sf->fi);
        if (o->comment_mode == 3 ||
            (o->comment_mode == 2) ||
            (o->comment_mode == 1 && do_add)) {
            char cbuf[256];
            printf("Enter comment for \"%s\" (press Enter to finish):\n",
                   sf->stored);
            fflush(stdout);
            if (fgets(cbuf, sizeof(cbuf), stdin)) {
                size_t l = strlen(cbuf);
                while (l > 0 && (cbuf[l - 1] == '\n' || cbuf[l - 1] == '\r'))
                    cbuf[--l] = 0;
                if (l > MAX_FILECOMMENT) l = MAX_FILECOMMENT;
                memcpy(nde.comment, cbuf, l);
                nde.comment[l] = 0;
            }
        }
        if (do_add) {
            if (!out_list_add(&list, &nde, filebuf.data, (u32)filebuf.len)) {
                buf_free(&filebuf); src_list_free(&srcs); out_list_free(&list);
                return RET_OUTOFMEMORY;
            }
            printf("Adding %s\n", sf->stored);
        } else {
            OutEntry *oe = &list.items[found];
            char oldcomment[MAX_FILECOMMENT + 1];
            strcpy(oldcomment, oe->de.comment);
            if (oe->data) free(oe->data);
            oe->de = nde;
            strcpy(oe->de.comment, oldcomment);
            oe->data = filebuf.data;
            oe->data_len = (u32)filebuf.len;
            printf("Updating %s\n", sf->stored);
        }
        processed++;
        procflags[i] = 1;
    }
    if (!processed && !archive_exists) {
        src_list_free(&srcs);
        out_list_free(&list);
        return 3;
    }
    if (!build_archive(&list, o, have_comment ? archcomment : NULL,
                       archcomment_len, &out)) {
        src_list_free(&srcs); out_list_free(&list);
        return RET_OUTOFMEMORY;
    }
    if (!write_archive_output(o->archive_path, &out, o)) {
        fprintf(stderr, "Cannot create \"%s\"\n", o->archive_path);
        buf_free(&out); src_list_free(&srcs); out_list_free(&list);
        return RET_IO;
    }
    if (o->recovery) {
        if (ar && ar->ecoffset) {
            printf("Archive \"%s\" already has error recovery data.\n",
                   o->archive_path);
        } else {
            Archive tmp_ar;
            int pr = parse_archive(&tmp_ar, o->archive_path, NULL, 0);
            if (pr == 0) {
                add_recovery_data(o->archive_path, &tmp_ar);
                archive_free(&tmp_ar);
            }
        }
    }
    if (o->archive_ts) {
        DirEntry tsde;
        memset(&tsde, 0, sizeof(tsde));
        tsde.mdate = 0; tsde.mtime = 0;
        tsde.attrib = 0x20;
        for (i = 0; i < list.count; i++) {
            DirEntry *de = &list.items[i].de;
            u32 a = ((u32)de->mdate << 16) | de->mtime;
            u32 b = ((u32)tsde.mdate << 16) | tsde.mtime;
            if (a > b) { tsde.mdate = de->mdate; tsde.mtime = de->mtime; }
        }
        set_file_time_attrib(o->archive_path, &tsde);
    }
    print_total_summary(&list, &out);
    if (o->delete_after || o->archive_bit) {
        int had_errors = 0;
        printf("Testing archive \"%s\"\n", o->archive_path);
        for (i = 0; i < list.count; i++) {
            DirEntry *de = &list.items[i].de;
            if (de->flags & DFLAG_DIR) continue;
            if (crc32_buf(list.items[i].data, list.items[i].data_len) != de->crc)
                had_errors++;
        }
        if (!had_errors) {
            printf("No errors found.\n");
            for (i = 0; i < srcs.count; i++) {
                if (!procflags[i]) continue;
                if (o->archive_bit) {
#ifdef _WIN32
                    DWORD attr = GetFileAttributesA(srcs.items[i].name);
                    if (attr != (DWORD)-1) {
                        if (o->archive_bit == 1)
                            attr &= ~(DWORD)FILE_ATTRIBUTE_ARCHIVE;
                        else
                            attr |= (DWORD)FILE_ATTRIBUTE_ARCHIVE;
                        SetFileAttributesA(srcs.items[i].name, attr);
                    }
#endif
                }
                if (o->delete_after) {
#ifdef _WIN32
                    DWORD attr = GetFileAttributesA(srcs.items[i].name);
                    if (attr != (DWORD)-1 &&
                        (attr & FILE_ATTRIBUTE_READONLY)) {
                        if (!o->yes) {
                            char ans[64];
                            printf("File \"%s\" is marked read-only. Delete anyway (%s)? ",
                                   srcs.items[i].name, "Yes/No/All/nOne");
                            fflush(stdout);
                            if (!fgets(ans, sizeof(ans), stdin)) continue;
                            if (tolower((unsigned char)ans[0]) != 'y' &&
                                tolower((unsigned char)ans[0]) != 'a') continue;
                        }
                        SetFileAttributesA(srcs.items[i].name,
                                           attr & ~(DWORD)FILE_ATTRIBUTE_READONLY);
                    }
                    DeleteFileA(srcs.items[i].name);
#else
                    remove(srcs.items[i].name);
#endif
                }
            }
        } else {
            printf("%d file%s ha%s errors.\n", had_errors,
                   had_errors == 1 ? "" : "s", had_errors == 1 ? "s" : "ve");
        }
    }
    buf_free(&out);
    src_list_free(&srcs);
    out_list_free(&list);
    free(procflags);
    return 0;
}

/* ================================================================== */
/* error output                                                       */
/* ================================================================== */
static void print_error_code(int code, const char *path, const char *arg)
{
    (void)arg;
    switch (code) {
    case -100:
        fprintf(stderr, "Error #10: Cannot open \"%s\" - File not found\n", path);
        break;
    case -1000:
        fprintf(stderr, "Error #35: Archive data is damaged.\n");
        break;
    case -13:
        fprintf(stderr, "Error #35: Archive data is damaged.\n");
        break;
    case EIMP_NOT_IMP:
        fprintf(stderr, "Error #32: File \"%s\" is not an IMP archive, or is corrupted.\n", path);
        break;
    case EIMP_BAD_DIR:
        fprintf(stderr, "Error #34: Archive directory is damaged.\n");
        break;
    case EIMP_DAMAGED:
        fprintf(stderr, "Error #35: Archive data is damaged.\n");
        break;
    case EIMP_EOF:
        fprintf(stderr, "Error #50: Unexpected end of file in \"%s\"\n", path);
        break;
    case EIMP_OUTOFMEMORY:
        fprintf(stderr, "Error #2: Out of memory.\n");
        break;
    case -33:
        fprintf(stderr, "Error #? : This archive requires a newer version of IMP.\n");
        break;
    default:
        fprintf(stderr, "Error #%d: Operation failed on \"%s\".\n", -code, path);
        break;
    }
}

static int archive_parse_or_report(Archive *ar, const char *path)
{
    int r = parse_archive(ar, path, NULL, 0);
    if (r < 0) {
        if (r == -100) print_error_code(-100, path, NULL);
        else if (r == -1000 || r == -13) print_error_code(-1000, path, NULL);
        else print_error_code(r, path, NULL);
    }
    return r;
}

/* ================================================================== */
/* command line parsing                                               */
/* ================================================================== */
static void add_pat(char **arr, int *n, const char *s)
{
    if (*n >= 256) return;
    arr[*n] = (char *)malloc(strlen(s) + 1);
    if (arr[*n]) {
        strcpy(arr[*n], s);
        (*n)++;
    }
}

static int read_listfile_patterns(const char *file, char **arr, int *n)
{
    FILE *f = fopen(file, "r");
    char line[512];
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r' ||
                         line[l - 1] == ' ' || line[l - 1] == '\t'))
            line[--l] = 0;
        if (line[0]) add_pat(arr, n, line);
    }
    fclose(f);
    return 1;
}

static int parse_date_arg(const char *s, Options *o, int is_before,
                          char *bad, size_t badsz)
{
    u32 date = 0, tod = 0;
    int len;
    const char *p = s;
    struct tm *tm;
    time_t now;
    if (*p == 'b' || *p == 'B') p++;
    len = (int)strlen(p);
    {
        size_t cp = (size_t)len;
        if (cp > 6) cp = 6;
        memcpy(bad, p, cp);
        bad[cp] = 0;
    }
    if (len == 0) {
        now = time(NULL);
        tm = localtime(&now);
        if (tm) {
            u16 dd = 0, tt = 0;
            dos_from_time(tm, &dd, &tt);
            date = (u32)dd << 16;
            tod = tt;
        }
    } else {
        char digits[32];
        int i;
        for (i = 0; i < len && i < 30 && isdigit((unsigned char)p[i]); i++)
            digits[i] = p[i];
        digits[i] = 0;
        len = i;
        if (len == 0) return 0;
        if (len > 6) {
            char dbuf[8];
            int j;
            long dv, tv;
            int yy, mo, dd, yy2, hh, mm, ss;
            for (j = 0; j < 6; j++)
                dbuf[j] = (j < len) ? digits[j] : '0';
            dbuf[6] = 0;
            dv = atol(dbuf);
            yy = (int)(dv / 10000);
            mo = (int)((dv / 100) % 100);
            dd = (int)(dv % 100);
            if (mo < 1 || mo > 12 || dd < 1 || dd > 31) return 0;
            yy2 = yy - 80;
            if (yy2 < 0) yy2 += 100;
            date = ((u32)mo << 21) | ((u32)dd << 16) | ((u32)yy2 << 25);
            tv = atol(digits + 6);
            ss = (int)(tv % 100);
            mm = (int)((tv / 100) % 100);
            hh = (int)(tv / 10000);
            if (hh > 23 || mm > 59 || ss > 59) return 0;
            tod = ((u32)hh << 11) | ((u32)mm << 5) | ((u32)(ss / 2));
        } else {
            long dv = atol(digits);
            int yy = (int)(dv / 10000);
            int mo = (int)((dv / 100) % 100);
            int dd = (int)(dv % 100);
            int yy2 = yy - 80;
            if (yy2 < 0) yy2 += 100;
            if (len != 6 || mo < 1 || mo > 12 || dd < 1 || dd > 31)
                return 0;
            date = ((u32)mo << 21) | ((u32)dd << 16) | ((u32)yy2 << 25);
            tod = 0;
        }
    }
    if (!date && !tod) return 0;
    {
        u32 packed = date | tod;
        if (is_before) {
            o->date_to = packed;
            o->date_to_set = 1;
        } else {
            o->date_from = packed;
            o->date_from_set = 1;
        }
    }
    return 1;
}

static const char *usage_text1 =
" Usage: imp [command] [-<switches>] <archive name> [@listfile] <files...>\n"
"\n"
" Commands\n"
"  a  Add files                      j  Join multi-volume archive\n"
"  b  Rebuild archive                l  List archive contents\n"
"  c  Comment archive and/or files   r  Add, delete or use error recovery data\n"
"  d  Delete files                   t  Test archive\n"
"  e  Extract files                  u  Update archive\n"
"  f  Freshen files                  v  List archive contents verbosely\n"
"\n"
" Switches\n"
"  -0  Store without compression      -pf Store full path names\n"
"  -1  Algorithm 1                    -pl Store relative path names\n"
"  -2  Algorithm 2                    -q  Query on each file\n"
"  -g  No progress monitor            -r  Recurse subdirectories\n"
"  -i  Specify archive comment        -ts Set archive time stamp\n"
"  -j  Do not test cipher key         -v[size]  Span multiple volumes\n"
"  -m<1/2/3>  Level 1,2,3 (-1 only)   -vp Always prompt for next volume\n"
"  -mm Multimedia filter              -vs[n]  Start from volume n\n"
"  -n  New files only                 -x<filename>  Exclude files\n"
"  -o<path>  Specify output path      -x@<listfile>  Exclude list of files\n"
"  -p- Don't store or create paths    -y  Answer Yes to questions\n"
"  -a<a<0/1>,h<0/1>,r<0/1>,s<0/1>>  Select required attributes for add or update\n"
"  -b<0/1>  Clear or set archive bit\n"
"  -c[u/a]  Comment new files; new and updated files; all files\n"
"  -d  Delete files after adding / decipher archive / delete error recovery data\n"
"  -e  Add error recovery information\n"
"  -f  Freshen existing files on extraction\n"
"  -l  Create a list of filenames found\n"
"  -pt<path>  Truncate <path> from stored or extracted path\n"
"  -rw  Recurse subdirectories for wild-cards only\n"
"  -s[n/e/d/s]  Set solid unit size / sort by name; extension; date; size\n"
"  -t[YYMMDDHHMMSS]  On or after date/time\n"
"  -tb[YYMMDDHHMMSS]  Before date/time\n"
"  -u<size>  Specify block size (in kilobytes) for compression\n"
"  -w<dir>  Specify working directory\n"
"  -wu  Use working directory\n";

static int switch_allowed(Options *o, int kind)
{
    int c = o->command;
    switch (kind) {
    case 0: /* compression method */
        return c == 0 || c == 1 || c == 2;
    case 1: /* -c file comment */
        return c == 0 || c == 1 || c == 2 || c == 9;
    case 2: /* -e recovery */
        return c == 0 || c == 1 || c == 2 || c == 3 || c == 6;
    case 3: /* -f freshen extract */
        return c == 4;
    case 4: /* -n new only */
        return c == 0;
    case 5: /* -l list file */
        return c == 0 || c == 1 || c == 2 || c == 3 || c == 4;
    case 6: /* -o output path */
        return c == 0 || c == 1 || c == 2 || c == 4;
    case 7: /* -p path options */
        return c == 0 || c == 4 || c == 5 || c == 6 || c == 11 || c == 13;
    case 8: /* -s unit size */
        return c == 0 || c == 2;
    case 9: /* -a attributes */
        return c == 0 || c == 1 || c == 2;
    case 10: /* -i archive comment */
        return c == 0 || c == 1 || c == 2 || c == 3 || c == 9 || c == 10;
    case 11: /* -m compression level */
        return c == 0 || c == 1 || c == 2;
    case 12: /* -u block size */
        return c == 0 || c == 1 || c == 2;
    case 13: /* -t date / -ts */
        return c == 0 || c == 1 || c == 2 || c == 3 || c == 4 || c == 5 || c == 9;
    case 14: /* -b archive bit */
        return c == 0 || c == 1 || c == 2 || c == 4;
    default:
        return 1;
    }
}

static const char *command_switch_name(int c, int verbose)
{
    switch (c) {
    case 0: return "a";
    case 1: return "f";
    case 2: return "u";
    case 3: return "d";
    case 4: return "e";
    case 5: return verbose ? "v" : "l";
    case 6: return "r";
    case 9: return "c";
    case 10: return "b";
    case 11: return "j";
    case 13: return "t";
    default: return "?";
    }
}

static int parse_switches(int argc, char **argv, Options *o)
{
    int ai;
    for (ai = 1; ai < argc; ai++) {
        const char *arg = argv[ai];
        const char *p;
        if (arg[0] != '-' || arg[1] == 0) continue;
        p = arg + 1;
        while (*p) {
            char origc = *p;
            char c = (char)tolower((unsigned char)*p);
            p++;
            if ((c == '0' || c == '1' || c == '2' || c == 'm') &&
                !switch_allowed(o, c == 'm' ? 11 : 0)) {
                o->error_kind = 2;
                strcpy(o->error_switch, "");
                o->error_switch[0] = origc;
                o->error_switch[1] = 0;
                return 0;
            }
            if (c == 'c' && !switch_allowed(o, 1)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'e' && !switch_allowed(o, 2)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'f' && !switch_allowed(o, 3)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'n' && !switch_allowed(o, 4)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'l' && !switch_allowed(o, 5)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'o' && !switch_allowed(o, 6)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'p' && !switch_allowed(o, 7)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 's' && o->command != 5 && o->command != 9 &&
                !switch_allowed(o, 8)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'a' && !switch_allowed(o, 9)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'i' && !switch_allowed(o, 10)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'u' && !switch_allowed(o, 12)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 't' && !switch_allowed(o, 13)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            if (c == 'b' && !switch_allowed(o, 14)) {
                o->error_kind = 2; o->error_switch[0] = origc; o->error_switch[1] = 0; return 0;
            }
            switch (c) {
            case '0':
                o->algorithm = 0; o->alg_set = 1; break;
            case '1':
                o->algorithm = 1; o->alg_set = 1; break;
            case '2':
                o->algorithm = 2; o->alg_set = 1; break;
            case 'a':
                if (*p == '-') { p++; break; }
                while (*p) {
                    char ac;
                    u32 bit = 0;
                    ac = (char)tolower((unsigned char)*p++);
                    if (ac == ',') continue;
                    if (ac == 'a') bit = 0x20u;
                    else if (ac == 'h') bit = 0x02u;
                    else if (ac == 'r') bit = 0x01u;
                    else if (ac == 's') bit = 0x04u;
                    else if (ac == 'd') bit = 0x10u;
                    else {
                        o->error_kind = 2;
                        o->error_switch[0] = origc; o->error_switch[1] = 0;
                        return 0;
                    }
                    if (*p == '0' || *p == '1') {
                        if (*p == '0') o->attr_exclude |= bit;
                        else o->attr_include |= bit;
                        p++;
                    } else {
                        o->attr_include |= bit;
                    }
                    if (*p == ',') p++;
                }
                break;
            case 'b':
                if (*p == '-') { o->archive_bit = 0; p++; break; }
                if (*p == '0' || *p == '1') {
                    o->archive_bit = (*p == '1') ? 2 : 1;
                    p++;
                }
                break;
            case 'c':
                if (*p == '-') { o->comment_mode = 0; p++; }
                else if (*p == 'a' || *p == 'A') { o->comment_mode = 3; p++; }
                else if (*p == 'u' || *p == 'U') { o->comment_mode = 2; p++; }
                else o->comment_mode = 1;
                break;
            case 'd':
                if (*p == '-') { o->delete_after = 0; p++; }
                else o->delete_after = 1;
                break;
            case 'e':
                if (*p == '-') { o->recovery = 0; p++; }
                else o->recovery = 1;
                break;
            case 'f':
                if (*p == '-') { o->freshen_extract = 0; p++; }
                else o->freshen_extract = 1;
                break;
            case 'g':
                if (*p == '-') { o->no_progress = 0; p++; }
                else o->no_progress = 1;
                break;
            case 'i':
                if (*p == 0) {
                    o->arch_comment_mode = 1;
                    break;
                }
                if (*p == '-') { o->arch_comment_mode = 0; p++; break; }
                if (stricmp_win(p, "delete") == 0) {
                    o->arch_comment_mode = 3;
                    p += strlen(p);
                } else {
                    o->arch_comment_mode = 2;
                    strncpy(o->arch_comment_file, p, MAX_PATH_LEN - 1);
                    o->arch_comment_file[MAX_PATH_LEN - 1] = 0;
                    o->arch_comment_file_set = 1;
                    p += strlen(p);
                }
                break;
            case 'j':
                if (*p == '-') p++;
                break;
            case 'l':
                if (*p == 0) { o->list_stdout = 1; break; }
                if (*p == '-') { o->list_stdout = 0; o->listfile_set = 0; p++; break; }
                strncpy(o->listfile, p, MAX_PATH_LEN - 1);
                o->listfile[MAX_PATH_LEN - 1] = 0;
                o->listfile_set = 1;
                p += strlen(p);
                break;
            case 'm':
                if (*p == 'm' || *p == 'M') { o->multimedia = 1; p++; }
                else if (*p == '1' || *p == '2' || *p == '3') {
                    o->level = *p - '1'; p++;
                } else {
                    o->error_kind = 2;
                    o->error_switch[0] = origc; o->error_switch[1] = 0;
                    return 0;
                }
                break;
            case 'n':
                if (*p == '-') { o->new_only = 0; p++; }
                else o->new_only = 1;
                break;
            case 'o':
                if (*p == '-') {
                    o->outpath_set = 0; o->outpath[0] = 0; p++;
                } else if (*p) {
                    strncpy(o->outpath, p, MAX_PATH_LEN - 1);
                    o->outpath[MAX_PATH_LEN - 1] = 0;
                    normalize_slashes(o->outpath);
                    /* original appends backslash if missing */
                    {
                        size_t l = strlen(o->outpath);
                        if (l && o->outpath[l - 1] != '\\' &&
                            o->outpath[l - 1] != '/' && l + 1 < MAX_PATH_LEN) {
                            o->outpath[l] = PATHSEP; o->outpath[l + 1] = 0;
                        }
                    }
                    o->outpath_set = 1;
                    p += strlen(p);
                } else {
                    o->outpath_set = 0; o->outpath[0] = 0;
                }
                break;
            case 'p':
                if (*p == 0) { o->p_rel = 1; break; }
                if (*p == '-') { o->p_nopath = 1; o->p_full = 0; o->p_rel = 0; p++; }
                else if (*p == 'f' || *p == 'F') { o->p_full = 1; o->p_nopath = 0; o->p_rel = 0; p++; }
                else if (*p == 'l' || *p == 'L') { o->p_rel = 1; o->p_nopath = 0; o->p_full = 0; p++; }
                else if (*p == 't' || *p == 'T') {
                    p++;
                    while (*p == '\\' || *p == '/') p++;
                    strncpy(o->p_trunc, p, MAX_PATH_LEN - 1);
                    o->p_trunc[MAX_PATH_LEN - 1] = 0;
                    normalize_slashes(o->p_trunc);
                    {
                        size_t l = strlen(o->p_trunc);
                        while (l > 0 && (o->p_trunc[l - 1] == '\\' || o->p_trunc[l - 1] == '/'))
                            o->p_trunc[--l] = 0;
                    }
                    o->p_trunc_set = 1;
                    p += strlen(p);
                }
                break;
            case 'q':
                if (*p == '-') { o->query = 0; p++; }
                else o->query = 1;
                break;
            case 'r':
                o->recurse = 1;
                o->recurse_wild_only = 0;
                if (*p == '-') { o->recurse = 0; p++; }
                else if (*p == 'w' || *p == 'W') { o->recurse_wild_only = 1; p++; }
                break;
            case 's':
                if (o->command == 5 || o->command == 9) {
                    o->sort_mode = 1;
                    if (*p == '-') { o->sort_mode = 0; p++; }
                    else if (*p) {
                        char sc;
                        if (*p == 'r' || *p == 'R') { o->sort_reverse = 1; p++; }
                        sc = (char)tolower((unsigned char)*p++);
                        if (sc == 'n') o->sort_mode = 1;
                        else if (sc == 'e') o->sort_mode = 2;
                        else if (sc == 'd') o->sort_mode = 4;
                        else if (sc == 's') o->sort_mode = 3;
                        else p--;
                        if (*p == 'r' || *p == 'R') { o->sort_reverse = 1; p++; }
                    }
                } else {
                    long val;
                    if (!isdigit((unsigned char)*p)) {
                        strcpy(o->error_switch, "-s");
                        return 0;
                    }
                    val = atol(p);
                    while (isdigit((unsigned char)*p)) p++;
                    if (val == 0) { o->unit_set = 0; }
                    else {
                        if (val == 1) val = 65536;
                        else if (val == 2) val = 262144;
                        else if (val == 3) val = 4194304;
                        else if (val == 4) val = 16777216;
                        else {
                            if (*p == 'k' || *p == 'K') { val *= 1024; p++; }
                        }
                        if (val < 0) val = 65536;
                        o->unit_size = (u32)val;
                        o->unit_set = 1;
                    }
                }
                break;
            case 't':
                if (*p == 's' || *p == 'S') {
                    o->archive_ts = 1;
                    p++;
                    if (*p == '-') { o->archive_ts = 0; p++; }
                } else {
                    int before = 0;
                    const char *tp = p;
                    if (*tp == 'b' || *tp == 'B') { before = 1; tp++; }
                    if (!parse_date_arg(tp, o, before, o->error_text,
                                        sizeof(o->error_text))) {
                        o->error_kind = 3;
                        return 0;
                    }
                    p += strlen(p);
                }
                break;
            case 'u':
                if (*p == '-') { o->block_size = 1024000u; o->block_set = 0; p++; break; }
                if (isdigit((unsigned char)*p)) {
                    long val = atol(p);
                    while (isdigit((unsigned char)*p)) p++;
                    val <<= 10;
                    if (val < 102400) val = 102400;
                    if (val > 1024000) val = 1024000;
                    o->block_size = (u32)val;
                    o->block_set = 1;
                }
                break;
            case 'v':
                (void)origc;
                if (*p == '-') {
                    o->volume_mode = 0;
                    p++;
                    break;
                }
                if (*p == 0) {
                    o->volume_mode = 1;
                    break;
                }
                if (*p == 'p' || *p == 'P') {
                    o->volume_prompt = 1;
                    p++;
                    if (*p == '-') { o->volume_prompt = 0; p++; }
                    break;
                }
                if (*p == 's' || *p == 'S') {
                    p++;
                    if (isdigit((unsigned char)*p))
                        o->volume_start = atoi(p) - 1;
                    while (isdigit((unsigned char)*p)) p++;
                    break;
                }
                if (isdigit((unsigned char)*p)) {
                    u32 v = (u32)atol(p);
                    while (isdigit((unsigned char)*p)) p++;
                    if (v < 720u) {
                        if (v == 360u) v = 362496u;
                    } else if (v <= 720u) {
                        v = 730112u;
                    } else if (v >= 1200u) {
                        if (v <= 1200u) v = 1213952u;
                        else if (v == 1440u) v = 1457664u;
                    }
                    if (*p == 'k' || *p == 'K') { v <<= 10; p++; }
                    if (v > 0x7FFFFFFFu) v = 0x7FFFFFFFu;
                    o->volume_size = v;
                    o->volume_mode = 1;
                }
                p += strlen(p);
                break;
            case 'w':
                if (*p == '-') { o->workdir[0] = 0; o->workdir_set = 0; p++; }
                else if (*p == 'u' || *p == 'U') {
                    o->use_workdir = 1;
                    p++;
                    if (*p == '-') { o->use_workdir = 0; p++; }
                } else if (*p) {
                    strncpy(o->workdir, p, MAX_PATH_LEN - 1);
                    o->workdir[MAX_PATH_LEN - 1] = 0;
                    normalize_slashes(o->workdir);
                    o->workdir_set = 1;
                    p += strlen(p);
                }
                break;
            case 'x':
                if (*p == '@') {
                    read_listfile_patterns(p + 1, o->exclude, &o->nexclude);
                    p += strlen(p);
                } else if (*p) {
                    add_pat(o->exclude, &o->nexclude, p);
                    p += strlen(p);
                }
                break;
            case 'y':
                if (*p == '-') {
                    o->yes = 0; o->yes_readonly = 0; p++;
                    if (*p == 'r' || *p == 'R') p++;
                } else {
                    o->yes = 1;
                    if (*p == 'r' || *p == 'R') { o->yes_readonly = 1; p++; }
                }
                break;
            default:
                o->error_kind = 1;
                o->error_switch[0] = origc; o->error_switch[1] = 0;
                return 0;
            }
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    int i;
    Options o;
    int cmd_arg = -1;
    int archive_arg = -1;
    char **file_args = NULL;
    int nfile_args = 0;
    Archive ar;
    int have_ar = 0;
    int ret = 0;
    char archive_display[MAX_PATH_LEN];

    crc_init();
    memset(&o, 0, sizeof(o));
    o.command = 0;
    o.algorithm = 1;
    o.level = 1;
    o.date_to = 0xFFFFFFFFu;
    o.date_to_set = 1;
    o.date_from = 0;
    o.date_from_set = 1;
    o.volume_size = 0x7FFFFFFFu;

    /* banner first, as original */
    printf("IMP 1.12  High-Performance Archiver.  Copyright 1998-2000 Technelysium Pty Ltd.\n\n");

    if (argc < 2) {
        fputs(usage_text1, stdout);
        return RET_USERERR;
    }

    /* find command: first non-switch argument that is a single character */
    for (i = 1; i < argc; i++) {
        if (argv[i][0] == '-' || argv[i][0] == '@') continue;
        if (strlen(argv[i]) == 1) {
            int c = tolower((unsigned char)argv[i][0]);
            cmd_arg = i;
            switch (c) {
            case 'a': o.command = 0; break;
            case 'f': o.command = 1; break;
            case 'u': o.command = 2; break;
            case 'd': o.command = 3; break;
            case 'e': o.command = 4; break;
            case 'l': o.command = 5; o.verbose = 0; break;
            case 'v': o.command = 5; o.verbose = 1; break;
            case 'r': o.command = 6; break;
            case 'c': o.command = 9; break;
            case 'j': o.command = 11; break;
            case 't': o.command = 13; break;
            case 'b': o.command = 10; break;
            default: o.command = 0; break;
            }
        }
        break;
    }

    if (!parse_switches(argc, argv, &o)) {
        if (o.error_kind == 1)
            fprintf(stderr, "Error #2: Unknown switch \"%s\"\n", o.error_switch);
        else if (o.error_kind == 3)
            fprintf(stderr, "Error #5: Invalid date \"%s\"\n", o.error_text);
        else
            fprintf(stderr, "Error #3: Cannot use switch \"%s\" with command \"%s\"\n",
                    o.error_switch, command_switch_name(o.command, o.verbose));
        return 2;
    }
    if (o.volume_mode && o.volume_size < 10240u && !o.yes) {
        char ans[64];
        printf("Volume size is less than 10kb. Continue (y/n)? ");
        fflush(stdout);
        if (!fgets(ans, sizeof(ans), stdin) ||
            tolower((unsigned char)ans[0]) != 'y')
            return 0;
    }

    /* find archive argument: first non-switch, non-@, not command */
    for (i = cmd_arg >= 0 ? cmd_arg + 1 : 1; i < argc; i++) {
        if (argv[i][0] == '-' || argv[i][0] == '@') continue;
        archive_arg = i;
        break;
    }
    if (archive_arg < 0) {
        fprintf(stderr, "Error #? : No archive name specified.\n");
        return RET_USERERR;
    }
    strncpy(o.archive_path, argv[archive_arg], MAX_PATH_LEN - 1);
    o.archive_path[MAX_PATH_LEN - 1] = 0;
    normalize_slashes(o.archive_path);
    /* append .imp if no extension after last path separator */
    {
        const char *last = base_name(o.archive_path);
        if (!strchr(last, '.')) {
            if (strlen(o.archive_path) + 4 < MAX_PATH_LEN)
                strcat(o.archive_path, ".imp");
        }
    }
    strncpy(archive_display, o.archive_path, MAX_PATH_LEN - 1);
    archive_display[MAX_PATH_LEN - 1] = 0;

    /* collect file arguments */
    file_args = (char **)malloc((size_t)argc * sizeof(char *));
    if (!file_args) return RET_OUTOFMEMORY;
    for (i = archive_arg + 1; i < argc; i++) {
        if (argv[i][0] == '-') continue;
        if (argv[i][0] == '@') {
            if (o.command == 0 || o.command == 1 || o.command == 2) {
                file_args[nfile_args++] = argv[i];
            } else {
                read_listfile_patterns(argv[i] + 1, o.include, &o.ninclude);
                o.include_from_listfile = 1;
            }
            continue;
        }
        file_args[nfile_args++] = argv[i];
        add_pat(o.include, &o.ninclude, argv[i]);
    }
    if (o.command == 5 || o.command == 4 || o.command == 3 || o.command == 13) {
        /* the positional arguments are include patterns for these commands */
    } else {
        /* for add/update/freshen the include list is not used as filter */
    }

    /* -w/-wu select the temporary working directory; they do not
       change the process current directory used to resolve file names */

    if (o.command == 0 || o.command == 1 || o.command == 2) {
        int exists;
        FILE *tf = fopen(o.archive_path, "rb");
        exists = (tf != NULL);
        if (tf) fclose(tf);
        memset(&ar, 0, sizeof(ar));
        if (exists) {
            int pr = parse_archive(&ar, o.archive_path, NULL, 0);
            if (pr < 0) {
                if (pr == -100) { print_error_code(-100, o.archive_path, NULL); free(file_args); return 7; }
                if (pr == EIMP_NOT_IMP) {
                    fprintf(stderr, "Error #32: File \"%s\" is not an IMP archive, or is corrupted.\n",
                            o.archive_path);
                    free(file_args);
                    return 6;
                }
                print_error_code(-1000, o.archive_path, NULL);
                free(file_args);
                return 5;
            }
            have_ar = 1;
        }
        ret = cmd_add(&ar, &o, exists, file_args, nfile_args);
        if (have_ar) archive_free(&ar);
        free(file_args);
        return ret;
    }

    if (o.command == 4 && is_zip_name(o.archive_path)) {
        int rz = cmd_extract_zip(o.archive_path, &o);
        if (rz != -999) { free(file_args); return rz; }
    }

    if (o.command == 3 || o.command == 4 || o.command == 5 ||
        o.command == 6 || o.command == 9 || o.command == 10 ||
        o.command == 11 || o.command == 13) {
        int r = parse_archive(&ar, o.archive_path, NULL, 0);
        if (r < 0) {
            if (r == -201) {
                fprintf(stderr, "This is a multi-volume archive. Please start with the last disk.\n");
                free(file_args);
                return 2;
            }
            if (r == -202) {
                fprintf(stderr, "Error #10: Cannot open volume file for \"%s\" - File not found\n",
                        o.archive_path);
                free(file_args);
                return 7;
            }
            if (o.command == 6 && !o.recovery && !o.delete_after) {
                int rr = try_repair_without_header(o.archive_path, &o);
                if (rr >= 0) { free(file_args); return rr; }
            }
            if (r == -100) { print_error_code(-100, o.archive_path, NULL); free(file_args); return 7; }
            if (r == EIMP_NOT_IMP) { print_error_code(r, o.archive_path, NULL); free(file_args); return 6; }
            if (r == -1000 || r == -13) { print_error_code(-1000, o.archive_path, NULL); free(file_args); return 5; }
            print_error_code(r, o.archive_path, NULL);
            free(file_args);
            return 5;
        }
        have_ar = 1;
        if (o.command == 5) {
            ret = cmd_list(&ar, &o, file_args, nfile_args);
        } else if (o.command == 4) {
            ret = cmd_extract(&ar, &o, file_args, nfile_args);
        } else if (o.command == 13) {
            ret = cmd_test(&ar, &o);
        } else if (o.command == 3) {
            if (!o.ninclude) add_pat(o.include, &o.ninclude, "*");
            ret = cmd_delete(&ar, &o);
        } else if (o.command == 10) {
            ret = cmd_rebuild(&ar, &o);
        } else if (o.command == 9) {
            ret = cmd_comment(&ar, &o);
        } else if (o.command == 6) {
            ret = cmd_recovery(&ar, &o);
        } else if (o.command == 11) {
            ret = cmd_join(&ar, &o);
        }
        if (have_ar) archive_free(&ar);
        free(file_args);
        return ret;
    }

    free(file_args);
    return RET_USERERR;
}



