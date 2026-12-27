/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_wasm_trust.c - CA bundle files for the WARP engine
 *
 * Implements atls_trust.h.  A kernel cannot read files, and the parsed
 * certificates live in the memory of each Wasm context, so what is shared
 * here (atb_SharedTrust) is the PEM text.  A serial number tells
 * atls_wasm.c whether a context has already parsed it.
 *
 * The text is reference counted: AmiTlsBase holds one reference and each
 * TlsAttachSocket() another while it hands the text to the kernel, so
 * TlsClearTrustedCerts() on another task cannot free it under the call.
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
#include "atls_wasm.h"

/* Largest bundle read (the Mozilla bundle is about 220K). */
#ifndef ATLS_TRUST_MAX_FILE
#define ATLS_TRUST_MAX_FILE (2UL * 1024UL * 1024UL)
#endif
#define ATLS_TRUST_READ_CHUNK 16384UL

extern struct DosLibrary *DOSBase;

static ULONG atls_wt_serial = 0;

static BOOL
atls_wt_path_match(STRPTR a, STRPTR b)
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
atls_wt_read_file(STRPTR path, ULONG *len_out, LONG *rc)
{
    BPTR fh;
    UBYTE *buf;
    UBYTE *nbuf;
    ULONG cap;
    ULONG total;
    LONG n;

    *rc = ERROR_TLS_IO;
    if (DOSBase == NULL) {
        return NULL;
    }
    fh = Open(path, MODE_OLDFILE);
    if (fh == 0) {
        return NULL;
    }
    cap = ATLS_TRUST_READ_CHUNK;
    total = 0;
    buf = (UBYTE *)AllocVec(cap, MEMF_PUBLIC);
    if (buf == NULL) {
        *rc = ERROR_TLS_OUT_OF_MEMORY;
    }
    while (buf != NULL) {
        if (total == cap) {
            nbuf = NULL;
            if (cap < ATLS_TRUST_MAX_FILE) {
                nbuf = (UBYTE *)AllocVec(cap * 2, MEMF_PUBLIC);
                if (nbuf == NULL) {
                    *rc = ERROR_TLS_OUT_OF_MEMORY;
                } else {
                    CopyMem((APTR)buf, (APTR)nbuf, total);
                }
            }
            FreeVec(buf);
            buf = nbuf;
            cap *= 2;
            continue;
        }
        n = Read(fh, (APTR)(buf + total), (LONG)(cap - total));
        if (n == 0) {
            break;
        }
        if (n < 0) {
            FreeVec(buf);
            buf = NULL;
            break;
        }
        total += (ULONG)n;
    }
    Close(fh);
    if (buf != NULL && total == 0) {
        FreeVec(buf);
        buf = NULL;
    }
    if (buf == NULL) {
        return NULL;
    }
    *len_out = total;
    *rc = 0;
    return (STRPTR)buf;
}

static struct AtlsWaTrust *
atls_wt_load(STRPTR path, LONG *rc)
{
    struct AtlsWaTrust *t;

    t = (struct AtlsWaTrust *)AllocVec(sizeof(*t), MEMF_PUBLIC | MEMF_CLEAR);
    if (t == NULL) {
        *rc = ERROR_TLS_OUT_OF_MEMORY;
        return NULL;
    }
    t->at_Pem = atls_wt_read_file(path, &t->at_Len, rc);
    if (t->at_Pem == NULL) {
        FreeVec(t);
        return NULL;
    }
    if (++atls_wt_serial == 0) {
        atls_wt_serial = 1;
    }
    t->at_Serial = atls_wt_serial;
    t->at_Refs = 1;
    return t;
}

/* atb_GlobalSema held */
static VOID
atls_wt_unref(struct AtlsWaTrust *t)
{
    if (t != NULL && --t->at_Refs == 0) {
        FreeVec(t->at_Pem);
        FreeVec(t);
    }
}

/* Drop the base's reference; atb_GlobalSema held */
static VOID
atls_wt_drop_shared(struct AmiTlsBase *base)
{
    struct AtlsWaTrust *t;

    t = (struct AtlsWaTrust *)base->atb_SharedTrust;
    base->atb_SharedTrust = NULL;
    atls_free_str(base->atb_SharedTrustPath);
    base->atb_SharedTrustPath = NULL;
    atls_wt_unref(t);
}

/*
 * The text of ctx's bundle, read on first use, with a reference for the
 * caller (atls_wa_trust_release).
 */
struct AtlsWaTrust *
atls_wa_trust_acquire(struct TlsContext *ctx, LONG *rc)
{
    struct AtlsWaTrust *t;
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
    t = (struct AtlsWaTrust *)TlsBase->atb_SharedTrust;
    if (t == NULL || !atls_wt_path_match(TlsBase->atb_SharedTrustPath, path)) {
        atls_wt_drop_shared(TlsBase);
        t = atls_wt_load(path, rc);
        if (t == NULL) {
            ReleaseSemaphore(&TlsBase->atb_GlobalSema);
            return NULL;
        }
        TlsBase->atb_SharedTrust = (APTR)t;
        TlsBase->atb_SharedTrustPath = atls_strdup(path);
    }
    t->at_Refs++;
    ReleaseSemaphore(&TlsBase->atb_GlobalSema);
    *rc = 0;
    return t;
}

VOID
atls_wa_trust_release(struct AtlsWaTrust *t)
{
    if (t == NULL) {
        return;
    }
    ObtainSemaphore(&TlsBase->atb_GlobalSema);
    atls_wt_unref(t);
    ReleaseSemaphore(&TlsBase->atb_GlobalSema);
}

/* t turned out to hold no certificate: do not keep it for the next caller */
VOID
atls_wa_trust_forget(struct AtlsWaTrust *t)
{
    ObtainSemaphore(&TlsBase->atb_GlobalSema);
    if ((struct AtlsWaTrust *)TlsBase->atb_SharedTrust == t) {
        atls_wt_drop_shared(TlsBase);
    }
    ReleaseSemaphore(&TlsBase->atb_GlobalSema);
}

/* ---- atls_trust.h ------------------------------------------------- */

VOID
atls_trust_clear(struct TlsContext *ctx)
{
    /* contexts never own a bundle; the base and running calls hold refs */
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
    ObtainSemaphore(&base->atb_GlobalSema);
    atls_wt_drop_shared(base);
    ReleaseSemaphore(&base->atb_GlobalSema);
    /* idle contexts still have the certificates parsed */
    atls_wa_pool_flush(base);
}

LONG
atls_trust_ensure(struct TlsContext *ctx)
{
    struct AtlsWaTrust *t;
    LONG rc;

    if (ctx == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (atls_context_ca_path(ctx) == NULL) {
        return 0;
    }
    t = atls_wa_trust_acquire(ctx, &rc);
    atls_wa_trust_release(t);       /* the base keeps its own reference */
    return rc;
}

/*
 * Only the BearSSL engine reads anchors through these two.  Here they exist
 * inside the Wasm contexts alone, so there are none to count or return.
 */
ULONG
atls_trust_anchor_count(struct TlsContext *ctx)
{
    (void)ctx;
    return 0;
}

APTR
atls_trust_anchors(struct TlsContext *ctx)
{
    (void)ctx;
    return NULL;
}
