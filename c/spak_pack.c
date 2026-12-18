/*
 * spak_pack.c - reference packer for the SPAK v1 format.
 *
 * Layout (all fields little-endian):
 *   0x00  magic "SPAK"
 *   0x04  version (1)
 *   0x05  flags (0)
 *   0x06  header size (16)
 *   0x08  uncompressed size
 *   0x0c  compressed payload size
 *   0x10  LZSS token stream
 *
 * Token stream is grouped in control bytes, bits read LSB-first:
 *   1 -> literal byte follows
 *   0 -> match: low offset byte, then (length - 3) << 4 | offset bits 8..11
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEADER_SIZE 16
#define MAX_INPUT (64u * 1024u * 1024u)
#define WINDOW 4095u
#define MIN_MATCH 3u
#define MAX_MATCH 18u
#define HASH_BITS 16
#define HASH_SIZE (1u << HASH_BITS)
#define MAX_CHAIN 256u

static uint32_t hash3(const uint8_t *p) {
    uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    return (v * 2654435761u) >> (32 - HASH_BITS);
}

static void put_u32le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xff);
    dst[1] = (uint8_t)((v >> 8) & 0xff);
    dst[2] = (uint8_t)((v >> 16) & 0xff);
    dst[3] = (uint8_t)((v >> 24) & 0xff);
}

struct writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int failed;
};

static void emit_byte(struct writer *w, uint8_t b) {
    if (w->failed) return;
    if (w->len == w->cap) {
        w->failed = 1;
        return;
    }
    w->buf[w->len++] = b;
}

static void flush_group(struct writer *w, uint8_t ctrl,
                        const uint8_t *tok, size_t count) {
    if (count == 0) return;
    emit_byte(w, ctrl);
    for (size_t i = 0; i < count; i++)
        emit_byte(w, tok[i]);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <input> <output>\n", argv[0]);
        return 2;
    }

    FILE *in = fopen(argv[1], "rb");
    if (!in) {
        fprintf(stderr, "spak_pack: cannot open %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    if (fseek(in, 0, SEEK_END) != 0) {
        fprintf(stderr, "spak_pack: seek failed\n");
        fclose(in);
        return 1;
    }
    long end = ftell(in);
    if (end < 0 || (unsigned long)end > MAX_INPUT) {
        fprintf(stderr, "spak_pack: input too large or unseekable (limit %u bytes)\n",
                MAX_INPUT);
        fclose(in);
        return 1;
    }
    rewind(in);
    size_t n = (size_t)end;
    uint8_t *src = malloc(n ? n : 1);
    if (!src) {
        fprintf(stderr, "spak_pack: out of memory\n");
        fclose(in);
        return 1;
    }
    if (n && fread(src, 1, n, in) != n) {
        fprintf(stderr, "spak_pack: short read\n");
        free(src);
        fclose(in);
        return 1;
    }
    fclose(in);

    size_t cap = HEADER_SIZE + n + n / 8 + 64;
    uint8_t *out = calloc(1, cap);
    int32_t *head = malloc(HASH_SIZE * sizeof(int32_t));
    int32_t *prev = malloc((n ? n : 1) * sizeof(int32_t));
    if (!out || !head || !prev) {
        fprintf(stderr, "spak_pack: out of memory\n");
        free(src);
        free(out);
        free(head);
        free(prev);
        return 1;
    }
    for (uint32_t i = 0; i < HASH_SIZE; i++)
        head[i] = -1;
    for (size_t i = 0; i < n; i++)
        prev[i] = -1;

    struct writer w = { out + HEADER_SIZE, cap - HEADER_SIZE, 0, 0 };
    uint8_t ctrl = 0;
    uint8_t tok[16];
    size_t tcount = 0;
    unsigned bits = 0;

    size_t pos = 0;
    while (pos < n) {
        size_t best_len = 0;
        size_t best_off = 0;

        if (pos + MIN_MATCH <= n) {
            uint32_t h = hash3(src + pos);
            int32_t cand = head[h];
            unsigned chain = 0;
            while (cand >= 0 && chain++ < MAX_CHAIN) {
                size_t dist = pos - (size_t)cand;
                if (dist == 0 || dist > WINDOW) break;
                size_t limit = n - pos;
                if (limit > MAX_MATCH) limit = MAX_MATCH;
                size_t len = 0;
                while (len < limit && src[cand + len] == src[pos + len])
                    len++;
                if (len >= MIN_MATCH && len > best_len) {
                    best_len = len;
                    best_off = dist;
                    if (len == MAX_MATCH) break;
                }
                cand = prev[cand];
            }
            prev[pos] = head[h];
            head[h] = (int32_t)pos;
        }

        if (best_len >= MIN_MATCH) {
            bits++;
            tok[tcount++] = (uint8_t)(best_off & 0xff);
            tok[tcount++] = (uint8_t)(((best_len - MIN_MATCH) << 4) |
                                      ((best_off >> 8) & 0x0f));
            for (size_t k = 1; k < best_len && pos + k < n; k++) {
                size_t p = pos + k;
                if (p + MIN_MATCH <= n) {
                    uint32_t h = hash3(src + p);
                    prev[p] = head[h];
                    head[h] = (int32_t)p;
                }
            }
            pos += best_len;
        } else {
            ctrl |= (uint8_t)(1u << bits);
            bits++;
            tok[tcount++] = src[pos];
            pos++;
        }

        if (bits == 8) {
            flush_group(&w, ctrl, tok, tcount);
            ctrl = 0;
            tcount = 0;
            bits = 0;
        }
    }
    flush_group(&w, ctrl, tok, tcount);

    if (w.failed || w.len > 0xffffffffu) {
        fprintf(stderr, "spak_pack: output buffer overflow\n");
        free(src);
        free(out);
        free(head);
        free(prev);
        return 1;
    }

    memcpy(out, "SPAK", 4);
    out[4] = 1;
    out[5] = 0;
    out[6] = HEADER_SIZE & 0xff;
    out[7] = HEADER_SIZE >> 8;
    put_u32le(out + 8, (uint32_t)n);
    put_u32le(out + 12, (uint32_t)w.len);

    FILE *of = fopen(argv[2], "wb");
    if (!of) {
        fprintf(stderr, "spak_pack: cannot open %s: %s\n", argv[2], strerror(errno));
        free(src);
        free(out);
        free(head);
        free(prev);
        return 1;
    }
    size_t total = HEADER_SIZE + w.len;
    if (fwrite(out, 1, total, of) != total) {
        fprintf(stderr, "spak_pack: write failed\n");
        fclose(of);
        free(src);
        free(out);
        free(head);
        free(prev);
        return 1;
    }
    fclose(of);
    fprintf(stderr, "spak_pack: %zu -> %zu bytes\n", n, w.len);
    free(src);
    free(out);
    free(head);
    free(prev);
    return 0;
}
