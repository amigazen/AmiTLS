/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_wasm.h - private definitions of the WARP engine's 68k half
 */

#ifndef ATLS_WASM_H
#define ATLS_WASM_H

#ifndef EXEC_TYPES_H
#include <exec/types.h>
#endif

#include "atls_kabi.h"

struct WasmContext;
struct AmiTlsBase;
struct TlsContext;

/*
 * A Wasm context with Mbed TLS running in it.  Starting PSA crypto and
 * parsing a CA bundle is most of the cost of a connection's setup, so a
 * context is kept after its connection ends and given to a later one.
 */
struct AtlsWaVm
{
    struct AtlsWaVm    *vm_Next;
    struct WasmContext *vm_Context;
    ULONG               vm_TrustSerial; /* at_Serial of its CA chain, or 0 */
    BOOL                vm_Dead;        /* a call failed: do not use again */
};

/* A CA bundle file in memory, as read.  Each Wasm context parses its own. */
struct AtlsWaTrust
{
    STRPTR  at_Pem;
    ULONG   at_Len;
    ULONG   at_Serial;                  /* never 0, new for every load */
    ULONG   at_Refs;                    /* under atb_GlobalSema */
};

struct AtlsEngineState
{
    struct AtlsWaVm *ws_Vm;
    ULONG   ws_InLen;       /* bytes of the current record in ws_In */
    ULONG   ws_InPos;       /* of those, taken by the kernel */
    ULONG   ws_OutLen;      /* bytes in ws_Out */
    ULONG   ws_OutPos;      /* of those, sent */
    ULONG   ws_Credit;      /* bytes encrypted but not yet reported written */
    ULONG   ws_Pending;     /* decrypted bytes held by the kernel */
    ULONG   ws_Count;       /* INFO_COUNT of the last call */
    LONG    ws_Detail;      /* INFO_DETAIL of the last call */
    BOOL    ws_NeedIn;      /* the kernel waits for a record */
    BOOL    ws_InBad;       /* ws_In holds a header that is not TLS */
    BOOL    ws_HsDone;      /* the kernel finished the handshake */
    BOOL    ws_Active;
    BOOL    ws_Broken;
    UBYTE   ws_Info[ATLS_K_INFO];
    UBYTE   ws_In[ATLS_K_IN];
    UBYTE   ws_Out[ATLS_K_OUT];
};

/* atls_wasm.c */
VOID atls_wa_pool_flush(struct AmiTlsBase *base);

/* atls_wasm_trust.c */
struct AtlsWaTrust *atls_wa_trust_acquire(struct TlsContext *ctx, LONG *rc);
VOID atls_wa_trust_release(struct AtlsWaTrust *t);
VOID atls_wa_trust_forget(struct AtlsWaTrust *t);

/* atls_wasm_entropy.c */
BOOL atls_wa_entropy_open(VOID);
VOID atls_wa_entropy_close(VOID);
VOID atls_wa_entropy(UBYTE *out, ULONG len);

#endif /* ATLS_WASM_H */
