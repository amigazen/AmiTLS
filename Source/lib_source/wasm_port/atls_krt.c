/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_krt.c - freestanding runtime of the amitls Wasm kernel: heap, clock,
 * zeroize.  String and format functions come from the AC build's
 * mbedtls_port/atls_mbedtls_libc.c; memcpy, memmove, memset, memcmp and
 * strlen are warp.library imports.
 *
 * The heap
 * --------
 * Parsing the Mozilla CA bundle leaves thousands of small live blocks, and
 * the big-number code then allocates and frees all through a handshake, so
 * finding a block must not walk the heap.  Sizes are rounded up to one of
 * four steps per power of two and each size has its own free list: both
 * malloc() and free() take constant time.  Blocks are never merged, which is
 * fine here because every connection asks for the same sizes again.
 *
 * Linear memory grows by at least half its size each time, because
 * warp.library copies it to grow it.
 */

#include "warpkernel.h"
#include "atls_krt.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <mbedtls/platform_time.h>
#include <mbedtls/platform_util.h>

/* ------------------------------------------------------------------ */
/* Heap                                                                */
/* ------------------------------------------------------------------ */

#define PAGE_BYTES      65536UL
#define GROW_MIN_PAGES  8UL
#define HEAP_HDR        8UL
#define HEAP_MAX        0x08000000UL    /* largest single block */
#define HEAP_CLASSES    96

struct FreeBlk
{
    struct FreeBlk *next;
};

extern unsigned char __heap_base;

static struct FreeBlk *FreeList[HEAP_CLASSES];
static unsigned long HeapTop;
static unsigned long HeapLimit;

/*
 * Classes 0-3 are 16, 32, 48 and 64 bytes.  After that, each power of two p
 * from 64 has the four sizes 1.25p, 1.5p, 1.75p and 2p.
 */
static unsigned int size_class(unsigned long n, unsigned long *size)
{
    unsigned int lg;
    unsigned long p;
    unsigned long step;
    unsigned long k;

    if (n <= 64)
    {
        k = (n + 15) / 16;
        *size = k * 16;
        return (unsigned int)k - 1;
    }
    lg = 31U - (unsigned int)__builtin_clzl(n - 1);
    p = 1UL << lg;
    step = p / 4;
    k = (n - p + step - 1) / step;
    *size = p + k * step;
    return 4U + (lg - 6U) * 4U + (unsigned int)k - 1U;
}

/* Make linear memory reach at least end */
static int heap_reach(unsigned long end)
{
    unsigned long have;
    unsigned long want;
    unsigned long grow;

    if (end <= HeapLimit)
        return 1;
    have = HeapLimit / PAGE_BYTES;
    want = (end - HeapLimit + PAGE_BYTES - 1) / PAGE_BYTES;
    grow = want;
    if (grow < have / 2)
        grow = have / 2;
    if (grow < GROW_MIN_PAGES)
        grow = GROW_MIN_PAGES;
    if (__builtin_wasm_memory_grow(0, grow) == (unsigned long)-1)
    {
        /* close to the context's WA_MaxPages: try the bare need */
        if (grow == want ||
            __builtin_wasm_memory_grow(0, want) == (unsigned long)-1)
            return 0;
        grow = want;
    }
    HeapLimit += grow * PAGE_BYTES;
    return 1;
}

void *malloc(size_t n)
{
    unsigned long size;
    unsigned long a;
    unsigned int c;
    struct FreeBlk *f;

    if (n == 0 || n > HEAP_MAX)
        return 0;
    c = size_class((unsigned long)n, &size);
    f = FreeList[c];
    if (f != 0)
    {
        FreeList[c] = f->next;
        return (void *)f;
    }
    if (HeapTop == 0)
    {
        HeapTop = ((unsigned long)&__heap_base + 15UL) & ~15UL;
        HeapLimit = (unsigned long)__builtin_wasm_memory_size(0) * PAGE_BYTES;
    }
    a = HeapTop;
    if (!heap_reach(a + HEAP_HDR + size))
        return 0;
    HeapTop = a + HEAP_HDR + size;
    *(unsigned long *)a = (unsigned long)c;
    return (void *)(a + HEAP_HDR);
}

void free(void *p)
{
    struct FreeBlk *f;
    unsigned long c;

    if (p == 0)
        return;
    c = *(unsigned long *)((unsigned long)p - HEAP_HDR);
    if (c >= HEAP_CLASSES)
        warp_abort(-2);         /* the block's header was overwritten */
    f = (struct FreeBlk *)p;
    f->next = FreeList[c];
    FreeList[c] = f;
}

void *calloc(size_t n, size_t m)
{
    void *p;

    if (n == 0 || m == 0 || n > HEAP_MAX / m)
        return 0;
    p = malloc(n * m);
    if (p != 0)
        memset(p, 0, n * m);
    return p;
}

void abort(void)
{
    warp_abort(-1);
    __builtin_unreachable();
}

/* ------------------------------------------------------------------ */
/* Clock                                                               */
/* ------------------------------------------------------------------ */

static wk_u32 NowSecs;
static wk_u32 NowMs;

void krt_set_time(wk_u32 secs, wk_u32 ms)
{
    NowSecs = secs;
    NowMs = ms;
}

time_t time(time_t *t)
{
    time_t now;

    now = (time_t)NowSecs;
    if (t != 0)
        *t = now;
    return now;
}

/* MBEDTLS_PLATFORM_MS_TIME_ALT */
mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return (mbedtls_ms_time_t)NowSecs * 1000 + (mbedtls_ms_time_t)NowMs;
}

/* ------------------------------------------------------------------ */
/* Zeroize                                                             */
/* ------------------------------------------------------------------ */

/*
 * MBEDTLS_PLATFORM_ZEROIZE_ALT.  Mbed TLS's own version calls memset()
 * through a volatile pointer, which here would put an import in the module's
 * function table.  The empty asm keeps the compiler from dropping the clear.
 */
void mbedtls_platform_zeroize(void *buf, size_t len)
{
    if (len != 0)
    {
        memset(buf, 0, len);
        __asm__ __volatile__("" : : "r"(buf) : "memory");
    }
}
