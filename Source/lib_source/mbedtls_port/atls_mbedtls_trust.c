/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_mbedtls_trust.c - PEM CA bundle trust store for the Mbed TLS engine
 *
 * Implements atls_trust.h.  As in the BearSSL build, one parsed bundle is
 * shared by every TlsContext that names the same path (atb_SharedTrust).
 * The store is reference counted: AmiTlsBase holds one reference and each
 * attached connection another, so TlsClearTrustedCerts() or a new bundle
 * path never frees certificates a live handshake is still using.
 *
 * Locking: callers hold the engine lock (atls_mb_lock); atb_GlobalSema is
 * taken inside it for the base fields.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/semaphores.h>
#include <dos/dos.h>

#include <proto/exec.h>
#include <proto/dos.h>

#include <libraries/amitls.h>

#include "private/atls_internal.h"
#include "atls_trust.h"
#include "atls_mbedtls.h"

#include <mbedtls/x509_crt.h>

/* Largest bundle read (the Mozilla bundle is about 220K). */
#ifndef ATLS_TRUST_MAX_FILE
#define ATLS_TRUST_MAX_FILE (2UL * 1024UL * 1024UL)
#endif
#define ATLS_TRUST_READ_CHUNK 16384UL

extern struct DosLibrary *DOSBase;

struct AtlsMbTrust
{
    mbedtls_x509_crt    mt_Chain;
    ULONG               mt_Count;
    ULONG               mt_Refs;
};

static BOOL
atls_mt_path_match(STRPTR a, STRPTR b)
{
    if (a == NULL || b == NULL) {
        return FALSE;
    }
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return (BOOL)(*a == *b);
}

static STRPTR
atls_mt_read_file(STRPTR path, ULONG *len_out, LONG *rc)
{
    BPTR fh;
    UBYTE *buf;
    UBYTE *nbuf;
    ULONG cap;
    ULONG total;
    LONG n;

    *rc = ERROR_TLS_IO;
    if (TlsBase != NULL) {
        atls_sync_proto_bases(TlsBase);
    }
    if (DOSBase == NULL) {
        return NULL;
    }
    fh = Open(path, MODE_OLDFILE);
    if (fh == 0) {
        return NULL;
    }
    cap = ATLS_TRUST_READ_CHUNK;
    buf = (UBYTE *)AllocVec(cap + 1, MEMF_ANY);
    total = 0;
    while (buf != NULL) {
        if (total == cap) {
            if (cap >= ATLS_TRUST_MAX_FILE) {
                FreeVec(buf);
                buf = NULL;
                break;
            }
            nbuf = (UBYTE *)AllocVec(cap * 2 + 1, MEMF_ANY);
            if (nbuf == NULL) {
                *rc = ERROR_TLS_OUT_OF_MEMORY;
                FreeVec(buf);
                buf = NULL;
                break;
            }
            CopyMem(buf, nbuf, total);
            FreeVec(buf);
            buf = nbuf;
            cap *= 2;
        }
        n = Read(fh, buf + total, (LONG)(cap - total));
        if (n < 0) {
            FreeVec(buf);
            buf = NULL;
            break;
        }
        if (n == 0) {
            break;
        }
        total += (ULONG)n;
    }
    Close(fh);
    if (buf == NULL) {
        return NULL;
    }
    if (total == 0) {
        FreeVec(buf);
        return NULL;
    }
    buf[total] = '\0';
    *len_out = total;
    *rc = 0;
    return (STRPTR)buf;
}

/*
 * PEM to DER for public certificates.  Mbed TLS's PEM reader decodes each
 * block twice with its constant-time base64 (five range-check calls per
 * character): 90% of an 820M-cycle load of the Mozilla bundle on a 68020.
 * Certificates are public, so a table decode is fine here.
 */
static UBYTE atls_mt_b64[256];
static BOOL atls_mt_b64_ready = FALSE;

static VOID
atls_mt_b64_init(VOID)
{
    static const char digits[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i;

    for (i = 0; i < 256; i++) {
        atls_mt_b64[i] = 0xFF;
    }
    for (i = 0; i < 64; i++) {
        atls_mt_b64[(UBYTE)digits[i]] = (UBYTE)i;
    }
    atls_mt_b64_ready = TRUE;
}

/* Decode src[0..len) into dst, skipping whitespace; -1 on bad input. */
static LONG
atls_mt_b64_decode(const UBYTE *src, ULONG len, UBYTE *dst)
{
    ULONG acc;
    LONG out;
    int bits;
    UBYTE v;
    UBYTE c;

    acc = 0;
    bits = 0;
    out = 0;
    while (len-- != 0) {
        c = *src++;
        if (c == '=') {
            break;
        }
        v = atls_mt_b64[c];
        if (v == 0xFF) {
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t') {
                continue;
            }
            return -1;
        }
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            dst[out++] = (UBYTE)(acc >> bits);
        }
    }
    return out;
}

static const UBYTE *
atls_mt_find(const UBYTE *p, const UBYTE *end, const char *tag)
{
    ULONG n;
    ULONG i;

    n = 0;
    while (tag[n] != '\0') {
        n++;
    }
    while ((ULONG)(end - p) >= n) {
        if (*p == (UBYTE)tag[0]) {
            for (i = 1; i < n && p[i] == (UBYTE)tag[i]; i++) {
            }
            if (i == n) {
                return p;
            }
        }
        p++;
    }
    return NULL;
}

/*
 * Parse every CERTIFICATE block of a PEM bundle into chain.  Returns the
 * number of blocks that failed (as mbedtls_x509_crt_parse does), or an
 * Mbed TLS error when nothing could be read.
 */
static int
atls_mt_parse_bundle(mbedtls_x509_crt *chain, const UBYTE *pem, ULONG len)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static const char endtag[] = "-----END CERTIFICATE-----";
    const UBYTE *p;
    const UBYTE *end;
    const UBYTE *b;
    const UBYTE *e;
    UBYTE *der;
    ULONG cap;
    LONG n;
    int failed;
    int r;

    if (!atls_mt_b64_ready) {
        atls_mt_b64_init();
    }
    der = NULL;
    cap = 0;
    failed = 0;
    p = pem;
    end = pem + len;
    for (;;) {
        b = atls_mt_find(p, end, begin);
        if (b == NULL) {
            break;
        }
        b += sizeof(begin) - 1;
        e = atls_mt_find(b, end, endtag);
        if (e == NULL) {
            break;
        }
        p = e + sizeof(endtag) - 1;
        if ((ULONG)(e - b) > cap) {
            if (der != NULL) {
                FreeVec(der);
            }
            cap = (ULONG)(e - b) + 64;
            der = (UBYTE *)AllocVec(cap, MEMF_ANY);
            if (der == NULL) {
                return MBEDTLS_ERR_X509_ALLOC_FAILED;
            }
        }
        n = atls_mt_b64_decode(b, (ULONG)(e - b), der);
        if (n <= 0) {
            failed++;
            continue;
        }
        r = mbedtls_x509_crt_parse_der(chain, der, (size_t)n);
        if (r == MBEDTLS_ERR_X509_ALLOC_FAILED) {
            FreeVec(der);
            return r;
        }
        if (r != 0) {
            failed++;
        }
    }
    if (der != NULL) {
        FreeVec(der);
    }
    return failed;
}

static struct AtlsMbTrust *
atls_mt_load(STRPTR path, LONG *rc)
{
    struct AtlsMbTrust *t;
    mbedtls_x509_crt *c;
    STRPTR pem;
    ULONG len;
    int r;

    pem = atls_mt_read_file(path, &len, rc);
    if (pem == NULL) {
        return NULL;
    }
    t = (struct AtlsMbTrust *)AllocVec(sizeof(*t), MEMF_ANY | MEMF_CLEAR);
    if (t == NULL) {
        FreeVec(pem);
        *rc = ERROR_TLS_OUT_OF_MEMORY;
        return NULL;
    }
    mbedtls_x509_crt_init(&t->mt_Chain);
    /* A bundle with some unparsable entries keeps the rest. */
    r = atls_mt_parse_bundle(&t->mt_Chain, (const UBYTE *)pem, len);
    FreeVec(pem);
    for (c = &t->mt_Chain; c != NULL; c = c->next) {
        if (c->raw.p != NULL) {
            t->mt_Count++;
        }
    }
    if (t->mt_Count == 0) {
        mbedtls_x509_crt_free(&t->mt_Chain);
        FreeVec(t);
        *rc = (r == MBEDTLS_ERR_X509_ALLOC_FAILED) ? ERROR_TLS_OUT_OF_MEMORY
                                                   : ERROR_TLS_PROTOCOL;
        return NULL;
    }
    t->mt_Refs = 1;
    *rc = 0;
    return t;
}

VOID
atls_mb_trust_release(struct AtlsMbTrust *t)
{
    if (t == NULL) {
        return;
    }
    if (--t->mt_Refs == 0) {
        mbedtls_x509_crt_free(&t->mt_Chain);
        FreeVec(t);
    }
}

mbedtls_x509_crt *
atls_mb_trust_chain(struct AtlsMbTrust *t)
{
    return (t != NULL) ? &t->mt_Chain : NULL;
}

/* Drop the base's reference; base fields under atb_GlobalSema. */
static VOID
atls_mt_drop_shared(struct AmiTlsBase *base)
{
    struct AtlsMbTrust *t;

    t = (struct AtlsMbTrust *)base->atb_SharedTrust;
    base->atb_SharedTrust = NULL;
    if (base->atb_SharedTrustPath != NULL) {
        atls_free_str(base->atb_SharedTrustPath);
        base->atb_SharedTrustPath = NULL;
    }
    atls_mb_trust_release(t);
}

/*
 * The store for ctx's bundle path, loading it on first use, with a
 * reference for the caller (release with atls_mb_trust_release).
 * Engine lock held.
 */
struct AtlsMbTrust *
atls_mb_trust_acquire(struct TlsContext *ctx, LONG *rc)
{
    struct AtlsMbTrust *t;
    STRPTR path;

    *rc = ERROR_TLS_INVALID_HANDLE;
    if (ctx == NULL || TlsBase == NULL) {
        return NULL;
    }
    path = atls_context_ca_path(ctx);
    if (path == NULL || path[0] == '\0') {
        /* peer verification without a CA bundle cannot succeed */
        *rc = ERROR_TLS_VERIFY;
        return NULL;
    }
    ObtainSemaphore(&TlsBase->atb_GlobalSema);
    t = (struct AtlsMbTrust *)TlsBase->atb_SharedTrust;
    if (t == NULL || !atls_mt_path_match(TlsBase->atb_SharedTrustPath, path)) {
        atls_mt_drop_shared(TlsBase);
        t = atls_mt_load(path, rc);
        if (t == NULL) {
            ReleaseSemaphore(&TlsBase->atb_GlobalSema);
            return NULL;
        }
        TlsBase->atb_SharedTrust = (APTR)t;
        TlsBase->atb_SharedTrustPath = atls_strdup(path);
    }
    t->mt_Refs++;
    ctx->tx_Trust = (APTR)t;
    ctx->tx_TrustShared = TRUE;
    ReleaseSemaphore(&TlsBase->atb_GlobalSema);
    *rc = 0;
    return t;
}

/* ---- atls_trust.h ------------------------------------------------- */

VOID
atls_trust_clear(struct TlsContext *ctx)
{
    /* contexts never own a store; the base and connections hold refs */
    if (ctx != NULL) {
        ctx->tx_Trust = NULL;
        ctx->tx_TrustShared = FALSE;
    }
}

VOID
atls_trust_global_clear(struct AmiTlsBase *base)
{
    if (base == NULL) {
        return;
    }
    atls_mb_lock();
    ObtainSemaphore(&base->atb_GlobalSema);
    atls_mt_drop_shared(base);
    ReleaseSemaphore(&base->atb_GlobalSema);
    atls_mb_unlock();
}

LONG
atls_trust_ensure(struct TlsContext *ctx)
{
    struct AtlsMbTrust *t;
    LONG rc;

    if (ctx == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (atls_context_ca_path(ctx) == NULL) {
        return 0;
    }
    atls_mb_lock();
    t = atls_mb_trust_acquire(ctx, &rc);
    atls_mb_trust_release(t);       /* the base keeps its own reference */
    atls_mb_unlock();
    return rc;
}

ULONG
atls_trust_anchor_count(struct TlsContext *ctx)
{
    struct AtlsMbTrust *t;

    if (ctx == NULL || ctx->tx_Trust == NULL) {
        return 0;
    }
    t = (struct AtlsMbTrust *)ctx->tx_Trust;
    return t->mt_Count;
}

/* Layout here is an mbedtls_x509_crt chain (not br_x509_trust_anchor). */
APTR
atls_trust_anchors(struct TlsContext *ctx)
{
    if (ctx == NULL || ctx->tx_Trust == NULL) {
        return NULL;
    }
    return (APTR)atls_mb_trust_chain((struct AtlsMbTrust *)ctx->tx_Trust);
}
