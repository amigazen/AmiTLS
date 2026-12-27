/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_wasm.c - TLS client engine on warp.library (WARP build of
 * amitls.library)
 *
 * The same atls_engine_* interface and caller-visible behaviour as
 * mbedtls_port/atls_mbedtls.c, with Mbed TLS running as a Wasm kernel
 * (atls_kernel.c; see atls_kabi.h for the calls).  This half moves TLS
 * records between the caller's socket and the kernel and does all waiting.
 *
 * TlsGetCertVerifyDetail() is as in the AC build: X.509 verify flags after
 * ERROR_TLS_VERIFY, otherwise an Mbed TLS error code.  If the kernel itself
 * failed it is the WATRAP_* or WAERR_* code of warp.library, which is a
 * small positive number where Mbed TLS codes are negative.
 *
 * Records
 * -------
 * A step gets exactly one TLS record, read from the socket by its header.
 * Reading further would leave encrypted data in here that the caller cannot
 * see: WaitSelect() on the socket would not report it and TlsPending() knows
 * only about decrypted bytes.
 *
 * Threading
 * ---------
 * Each connection has a Wasm context of its own, so unlike the AC build
 * there is no library-wide lock round the crypto.  A process runs the kernel
 * with WAF_ASYNC: a plain RunWasm() under UAE stops the whole emulated
 * machine until it returns, which for a handshake step is long enough to
 * notice.  A plain Task cannot do that and calls it synchronously.
 *
 * All socket calls go through the connection's own bsdsocket base (the local
 * SocketBase the pragmas pick up), never the library-global one, which every
 * amitls entry point rebinds to its own task's base.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/libraries.h>
#include <exec/semaphores.h>
#include <exec/tasks.h>
#include <dos/dos.h>

#include <proto/exec.h>
#include <proto/dos.h>

#include <sys/socket.h>
#include <sys/errno.h>
#include <proto/bsdsocket.h>

#include <libraries/warp.h>
#include <clib/warp_protos.h>
#ifdef __SASC
#include <pragmas/warp_pragmas.h>
#endif

#include <libraries/amitls.h>

#include "private/atls_internal.h"
#include "atls_trust.h"
#include "compiler.h"
#include "atls_wasm.h"

extern struct DosLibrary *DOSBase;

/* amitls_wasm.s: in a code hunk, so outside the a4 data area */
extern UBYTE __FAR__ AtlsWasmImage[];
extern ULONG __FAR__ AtlsWasmBytes;

struct Library *WarpBase = NULL;

/* Mbed TLS codes this half reports itself (net_sockets.h, ssl.h) */
#define ATLS_WA_ERR_SEND_FAILED  (-0x004EL)
#define ATLS_WA_ERR_RECV_FAILED  (-0x004CL)
#define ATLS_WA_ERR_CONN_EOF     (-0x7280L)

#define ATLS_WA_KIND_HANDSHAKE 0
#define ATLS_WA_KIND_READ      1
#define ATLS_WA_KIND_WRITE     2

#define ATLS_WA_DEFAULT_TIMEOUT 10UL        /* seconds */
#define ATLS_WA_SLICE_US        1000000UL

/* Amiga days start 1978-01-01, 2922 days after the Unix epoch. */
#define ATLS_WA_EPOCH_DAYS 2922UL

/* Idle contexts kept for later connections */
#define ATLS_WA_POOL_MAX 2

/* atls_wa_fill() */
#define ATLS_WA_FILL_READY   1
#define ATLS_WA_FILL_BLOCKED 0
#define ATLS_WA_FILL_ERROR   (-1)
#define ATLS_WA_FILL_EOF     (-2)

/* atls_wa_flush() */
#define ATLS_WA_FLUSH_DONE    0
#define ATLS_WA_FLUSH_BLOCKED 1
#define ATLS_WA_FLUSH_ERROR   (-1)

static struct WasmModule *atls_wa_module = NULL;
static ULONG atls_wa_fn_init;
static ULONG atls_wa_fn_trust;
static ULONG atls_wa_fn_setup;
static ULONG atls_wa_fn_step;
static ULONG atls_wa_fn_peer;
static ULONG atls_wa_fn_reset;

/* Idle contexts, under atb_GlobalSema */
static struct AtlsWaVm *atls_wa_pool = NULL;
static ULONG atls_wa_pool_count = 0;

/* ------------------------------------------------------------------ */
/* Calling the kernel                                                  */
/* ------------------------------------------------------------------ */

static VOID
atls_wa_args(struct WasmArgs *wa, struct AtlsWaVm *vm, ULONG func)
{
    UBYTE *p;
    ULONG i;

    p = (UBYTE *)wa;
    for (i = 0; i < sizeof(*wa); i++) {
        p[i] = 0;
    }
    wa->wa_Context = vm->vm_Context;
    wa->wa_Func = func;
}

/* An absent or empty buffer stays unused: the kernel sees a NULL pointer. */
static VOID
atls_wa_buf(struct WasmArgs *wa, int slot, APTR addr, ULONG len, UWORD dir,
    UWORD arg)
{
    if (addr == NULL || len == 0) {
        return;
    }
    wa->wa_Buf[slot].wb_Addr = addr;
    wa->wa_Buf[slot].wb_Len = len;
    wa->wa_Buf[slot].wb_Dir = dir;
    wa->wa_Buf[slot].wb_Arg = arg;
}

static ULONG
atls_wa_info(struct AtlsEngineState *st, ULONG offset)
{
    UBYTE *p;

    p = st->ws_Info + offset;
    return ((ULONG)p[0] << 24) | ((ULONG)p[1] << 16)
        | ((ULONG)p[2] << 8) | (ULONG)p[3];
}

/* The clock, treated as UTC, in the form the kernel wants */
static VOID
atls_wa_now(ULONG *secs, ULONG *ms)
{
    struct DateStamp ds;

    DateStamp(&ds);
    *secs = ((ULONG)ds.ds_Days + ATLS_WA_EPOCH_DAYS) * 86400UL
        + (ULONG)ds.ds_Minute * 60UL
        + (ULONG)ds.ds_Tick / TICKS_PER_SECOND;
    *ms = ((ULONG)ds.ds_Tick % TICKS_PER_SECOND) * (1000UL / TICKS_PER_SECOND);
}

/*
 * Run a prepared call to its end.  Returns the kernel's ATLS_K_* status and
 * takes DETAIL and COUNT from the info block, or marks the context dead: its
 * memory is in an unknown state after a trap.
 */
static LONG
atls_wa_call(struct AtlsEngineState *st, struct WasmArgs *wa)
{
    LONG err;

    st->ws_Detail = 0;
    st->ws_Count = 0;
    if (FindTask(NULL)->tc_Node.ln_Type == NT_PROCESS) {
        wa->wa_Flags = WAF_ASYNC;
        err = RunWasm(wa);
        if (err == WAERR_SUCCESS) {
            err = WaitForWasm(wa);
        } else {
            /* no worker to be had: the call can still run in place */
            wa->wa_Flags = 0;
            err = RunWasm(wa);
        }
    } else {
        err = RunWasm(wa);
    }
    if (err == WAERR_SUCCESS) {
        st->ws_Detail = (LONG)atls_wa_info(st, ATLS_KI_DETAIL);
        st->ws_Count = atls_wa_info(st, ATLS_KI_COUNT);
        return (LONG)wa->wa_Result[0];
    }
    st->ws_Vm->vm_Dead = TRUE;
    st->ws_Detail = (err == WAERR_TRAP) ? wa->wa_Trap : err;
    if (err == WAERR_TRAP && wa->wa_Trap == WATRAP_BREAK) {
        return ATLS_K_BREAK;
    }
    if (err == WAERR_NOMEM) {
        return ATLS_K_NOMEM;
    }
    return ATLS_K_TRAP;
}

static LONG
atls_wa_call_init(struct AtlsEngineState *st)
{
    struct WasmArgs wa;
    UBYTE seed[ATLS_K_SEED];
    volatile UBYTE *wipe;
    ULONG secs;
    ULONG ms;
    ULONG i;
    LONG status;

    ObtainSemaphore(&TlsBase->atb_GlobalSema);
    atls_wa_entropy(seed, sizeof(seed));
    ReleaseSemaphore(&TlsBase->atb_GlobalSema);
    atls_wa_now(&secs, &ms);

    atls_wa_args(&wa, st->ws_Vm, atls_wa_fn_init);
    wa.wa_Args[1] = sizeof(seed);
    wa.wa_Args[2] = secs;
    wa.wa_Args[3] = ms;
    atls_wa_buf(&wa, 0, (APTR)seed, sizeof(seed), WAB_IN, 0);
    atls_wa_buf(&wa, 1, (APTR)st->ws_Info, ATLS_K_INFO, WAB_OUT, 4);
    status = atls_wa_call(st, &wa);

    wipe = seed;
    for (i = 0; i < sizeof(seed); i++) {
        wipe[i] = 0;
    }
    return status;
}

static LONG
atls_wa_call_trust(struct AtlsEngineState *st, struct AtlsWaTrust *t)
{
    struct WasmArgs wa;

    atls_wa_args(&wa, st->ws_Vm, atls_wa_fn_trust);
    wa.wa_Args[1] = t->at_Len;
    atls_wa_buf(&wa, 0, (APTR)t->at_Pem, t->at_Len, WAB_IN, 0);
    atls_wa_buf(&wa, 1, (APTR)st->ws_Info, ATLS_K_INFO, WAB_OUT, 2);
    return atls_wa_call(st, &wa);
}

static LONG
atls_wa_call_setup(struct AtlsEngineState *st, STRPTR host, ULONG hostlen,
    STRPTR alpn, ULONG alpnlen, BOOL verify)
{
    struct WasmArgs wa;
    ULONG secs;
    ULONG ms;

    atls_wa_now(&secs, &ms);
    atls_wa_args(&wa, st->ws_Vm, atls_wa_fn_setup);
    wa.wa_Args[1] = hostlen;
    wa.wa_Args[3] = alpnlen;
    wa.wa_Args[4] = verify ? 1 : 0;
    wa.wa_Args[5] = secs;
    wa.wa_Args[6] = ms;
    atls_wa_buf(&wa, 0, (APTR)host, hostlen, WAB_IN, 0);
    atls_wa_buf(&wa, 1, (APTR)alpn, alpnlen, WAB_IN, 2);
    atls_wa_buf(&wa, 2, (APTR)st->ws_Info, ATLS_K_INFO, WAB_OUT, 7);
    return atls_wa_call(st, &wa);
}

/*
 * One atls_k_step().  Input is what is left of the record in ws_In; output
 * goes behind anything ws_Out still holds.  The out and read buffers are
 * WAB_INOUT because WAB_OUT would clear all of them on every call.
 */
static LONG
atls_wa_call_step(struct AtlsEngineState *st, ULONG op, APTR data, ULONG len)
{
    struct WasmArgs wa;
    ULONG inlen;
    ULONG room;
    ULONG produced;
    ULONG consumed;
    ULONG secs;
    ULONG ms;
    LONG status;

    inlen = 0;
    if (!st->ws_NeedIn) {
        inlen = st->ws_InLen - st->ws_InPos;
    }
    room = ATLS_K_OUT - st->ws_OutLen;
    atls_wa_now(&secs, &ms);

    atls_wa_args(&wa, st->ws_Vm, atls_wa_fn_step);
    wa.wa_Args[0] = op;
    wa.wa_Args[2] = inlen;
    wa.wa_Args[4] = room;
    wa.wa_Args[6] = len;
    wa.wa_Args[7] = secs;
    wa.wa_Args[8] = ms;
    atls_wa_buf(&wa, 0, (APTR)(st->ws_In + st->ws_InPos), inlen, WAB_IN, 1);
    atls_wa_buf(&wa, 1, (APTR)(st->ws_Out + st->ws_OutLen), room,
        WAB_INOUT, 3);
    atls_wa_buf(&wa, 2, data, len,
        (UWORD)((op == ATLS_K_OP_READ) ? WAB_INOUT : WAB_IN), 5);
    atls_wa_buf(&wa, 3, (APTR)st->ws_Info, ATLS_K_INFO, WAB_OUT, 9);
    status = atls_wa_call(st, &wa);
    if (st->ws_Vm->vm_Dead) {
        return status;
    }

    consumed = atls_wa_info(st, ATLS_KI_CONSUMED);
    produced = atls_wa_info(st, ATLS_KI_PRODUCED);
    st->ws_OutLen += produced;
    st->ws_InPos += consumed;
    if (st->ws_InPos >= st->ws_InLen) {
        st->ws_InPos = 0;
        st->ws_InLen = 0;
    }
    st->ws_Pending = atls_wa_info(st, ATLS_KI_PENDING);

    if (status == ATLS_K_WANT_READ
        || (atls_wa_info(st, ATLS_KI_FLAGS) & ATLS_KF_DRAINED) != 0) {
        /*
         * It must have used the whole record it got to need another.  A bad
         * header must be an error, never a request for more.
         */
        if ((inlen != 0 && st->ws_InLen != 0) || st->ws_InBad) {
            return ATLS_K_FAIL;
        }
        st->ws_NeedIn = TRUE;
    }
    if (status == ATLS_K_WANT_WRITE && produced == 0 && st->ws_OutLen == 0) {
        return ATLS_K_FAIL;     /* an empty buffer cannot be full */
    }
    return status;
}

/* ------------------------------------------------------------------ */
/* Contexts                                                            */
/* ------------------------------------------------------------------ */

static VOID
atls_wa_vm_delete(struct AtlsWaVm *vm)
{
    if (vm->vm_Context != NULL) {
        DeleteWasmContext(vm->vm_Context);
    }
    FreeVec(vm);
}

/* An idle context, if possible with the wanted CA chain, or a new one */
static struct AtlsWaVm *
atls_wa_vm_get(ULONG serial)
{
    struct AtlsWaVm *vm;
    struct AtlsWaVm **link;

    ObtainSemaphore(&TlsBase->atb_GlobalSema);
    link = &atls_wa_pool;
    while (*link != NULL && (*link)->vm_TrustSerial != serial) {
        link = &(*link)->vm_Next;
    }
    if (*link == NULL) {
        link = &atls_wa_pool;
    }
    vm = *link;
    if (vm != NULL) {
        *link = vm->vm_Next;
        vm->vm_Next = NULL;
        atls_wa_pool_count--;
    }
    ReleaseSemaphore(&TlsBase->atb_GlobalSema);
    if (vm != NULL) {
        return vm;
    }

    vm = (struct AtlsWaVm *)AllocVec(sizeof(*vm), MEMF_PUBLIC | MEMF_CLEAR);
    if (vm == NULL) {
        return NULL;
    }
    vm->vm_Context = CreateWasmContext(atls_wa_module, NULL);
    if (vm->vm_Context == NULL) {
        FreeVec(vm);
        return NULL;
    }
    return vm;
}

/* Take the connection out of st's context and keep the context if it is fit */
static VOID
atls_wa_vm_put(struct AtlsEngineState *st)
{
    struct AtlsWaVm *vm;
    struct WasmArgs wa;

    vm = st->ws_Vm;
    if (vm == NULL) {
        return;
    }
    if (!vm->vm_Dead) {
        atls_wa_args(&wa, vm, atls_wa_fn_reset);
        (void)atls_wa_call(st, &wa);
    }
    st->ws_Vm = NULL;
    if (!vm->vm_Dead) {
        ObtainSemaphore(&TlsBase->atb_GlobalSema);
        if (atls_wa_pool_count < ATLS_WA_POOL_MAX
            && TlsBase->atb_LibNode.lib_OpenCnt != 0) {
            vm->vm_Next = atls_wa_pool;
            atls_wa_pool = vm;
            atls_wa_pool_count++;
            vm = NULL;
        }
        ReleaseSemaphore(&TlsBase->atb_GlobalSema);
    }
    if (vm != NULL) {
        atls_wa_vm_delete(vm);
    }
}

VOID
atls_wa_pool_flush(struct AmiTlsBase *base)
{
    struct AtlsWaVm *vm;
    struct AtlsWaVm *next;

    ObtainSemaphore(&base->atb_GlobalSema);
    vm = atls_wa_pool;
    atls_wa_pool = NULL;
    atls_wa_pool_count = 0;
    ReleaseSemaphore(&base->atb_GlobalSema);
    while (vm != NULL) {
        next = vm->vm_Next;
        atls_wa_vm_delete(vm);
        vm = next;
    }
}

/*
 * CloseLib calls this for the last user, before it counts the library as
 * closed.  DeleteWasmContext() may Wait() for a warp.library worker, which
 * would break the Forbid() that Expunge depends on, so the idle contexts go
 * here while the open count still holds the library in memory.
 */
VOID
atls_wasm_idle(struct AmiTlsBase *base)
{
    atls_wa_pool_flush(base);
}

/* ------------------------------------------------------------------ */
/* Socket                                                              */
/* ------------------------------------------------------------------ */

/* errno is EWOULDBLOCK/EAGAIN for the base's last call */
static BOOL
atls_wa_would_block(struct Library *base)
{
    struct Library *SocketBase;
    LONG e;

    SocketBase = base;
    e = Errno();
    return (BOOL)(e == EWOULDBLOCK || e == EAGAIN);
}

static VOID
atls_wa_fd_only(fd_set *fds, LONG sock)
{
    UBYTE *p;
    ULONG i;

    p = (UBYTE *)fds;
    for (i = 0; i < sizeof(*fds); i++) {
        p[i] = 0;
    }
    FD_SET((int)sock, fds);
}

/* Send what ws_Out holds */
static LONG
atls_wa_flush(struct TlsConnection *conn, struct AtlsEngineState *st)
{
    struct Library *SocketBase;
    LONG r;

    SocketBase = conn->tc_SocketBase;
    if (st->ws_OutPos < st->ws_OutLen
        && (SocketBase == NULL || conn->tc_Sock < 0)) {
        return ATLS_WA_FLUSH_ERROR;
    }
    while (st->ws_OutPos < st->ws_OutLen) {
        r = send(conn->tc_Sock, (APTR)(st->ws_Out + st->ws_OutPos),
            (LONG)(st->ws_OutLen - st->ws_OutPos), 0);
        if (r > 0) {
            st->ws_OutPos += (ULONG)r;
            continue;
        }
        if (r < 0 && atls_wa_would_block(SocketBase)) {
            return ATLS_WA_FLUSH_BLOCKED;
        }
        return ATLS_WA_FLUSH_ERROR;
    }
    st->ws_OutPos = 0;
    st->ws_OutLen = 0;
    return ATLS_WA_FLUSH_DONE;
}

/*
 * Read the rest of the current record without blocking.  Something that is
 * not a TLS record is handed over as its header alone: Mbed TLS then reports
 * the error, and sends the alert, that the AC build gives.
 */
static LONG
atls_wa_fill(struct TlsConnection *conn, struct AtlsEngineState *st)
{
    struct Library *SocketBase;
    struct timeval tv;
    fd_set fds;
    ULONG want;
    LONG r;

    SocketBase = conn->tc_SocketBase;
    if (SocketBase == NULL || conn->tc_Sock < 0) {
        return ATLS_WA_FILL_ERROR;
    }
    for (;;) {
        want = ATLS_K_HDR;
        if (st->ws_InLen >= ATLS_K_HDR) {
            want += ((ULONG)st->ws_In[3] << 8) | (ULONG)st->ws_In[4];
            if (st->ws_In[0] < 0x14 || st->ws_In[0] > 0x18
                || want > ATLS_K_IN) {
                st->ws_InBad = TRUE;
                return ATLS_WA_FILL_READY;
            }
            if (st->ws_InLen >= want) {
                return ATLS_WA_FILL_READY;
            }
        }
        if (!conn->tc_NonBlocking) {
            atls_wa_fd_only(&fds, conn->tc_Sock);
            tv.tv_sec = 0;
            tv.tv_usec = 0;
            r = WaitSelect(conn->tc_Sock + 1, &fds, NULL, NULL, &tv, NULL);
            if (r == 0) {
                return ATLS_WA_FILL_BLOCKED;
            }
            if (r < 0) {
                return ATLS_WA_FILL_ERROR;
            }
        }
        r = recv(conn->tc_Sock, (APTR)(st->ws_In + st->ws_InLen),
            (LONG)(want - st->ws_InLen), 0);
        if (r == 0) {
            return ATLS_WA_FILL_EOF;
        }
        if (r < 0) {
            return atls_wa_would_block(SocketBase) ? ATLS_WA_FILL_BLOCKED
                                                   : ATLS_WA_FILL_ERROR;
        }
        st->ws_InLen += (ULONG)r;
    }
}

/*
 * Wait until the socket is readable (or writable).  Returns >0 ready,
 * 0 timeout, -1 error, -2 break signal (ATBT_BREAKMASK).
 */
static LONG
atls_wa_wait(struct TlsConnection *conn, BOOL for_write, ULONG micros)
{
    struct Library *SocketBase;
    struct timeval tv;
    fd_set fds;
    ULONG sigs;
    ULONG mask;
    LONG r;

    SocketBase = conn->tc_SocketBase;
    if (SocketBase == NULL || conn->tc_Sock < 0) {
        return -1;
    }
    atls_wa_fd_only(&fds, conn->tc_Sock);
    tv.tv_sec = micros / 1000000UL;
    tv.tv_usec = micros % 1000000UL;
    mask = (TlsBase != NULL) ? TlsBase->atb_BreakMask : 0;
    sigs = mask;
    r = WaitSelect(conn->tc_Sock + 1, for_write ? NULL : &fds,
        for_write ? &fds : NULL, NULL, &tv, (mask != 0) ? &sigs : NULL);
    if (r == 0 && mask != 0 && (sigs & mask) != 0) {
        /* hand the break back to the caller's own checks */
        SetSignal(sigs & mask, sigs & mask);
        return -2;
    }
    return r;
}

/*
 * The socket is not ready.  Returns 0 to try again, or an ERROR_TLS_* code:
 * WANT_* for callers that wait themselves, the timeout code once *budget_us
 * is spent.
 */
static LONG
atls_wa_wait_want(struct TlsConnection *conn, BOOL for_write,
    ULONG *budget_us, LONG timeout_code)
{
    ULONG slice;
    LONG w;

    if (conn->tc_ExternalWait || conn->tc_NonBlocking) {
        return for_write ? ERROR_TLS_WANT_WRITE : ERROR_TLS_WANT_READ;
    }
    if (*budget_us == 0) {
        return timeout_code;
    }
    slice = (*budget_us < ATLS_WA_SLICE_US) ? *budget_us : ATLS_WA_SLICE_US;
    w = atls_wa_wait(conn, for_write, slice);
    if (w == -2) {
        return ERROR_TLS_ABORTED;
    }
    if (w < 0) {
        return ERROR_TLS_IO;
    }
    if (w == 0) {
        *budget_us -= slice;
    }
    return 0;
}

static ULONG
atls_wa_budget(ULONG timeout_secs)
{
    if (timeout_secs == 0) {
        timeout_secs = ATLS_WA_DEFAULT_TIMEOUT;
    }
    if (timeout_secs > 4000UL) {
        timeout_secs = 4000UL;  /* microseconds must fit a ULONG */
    }
    return timeout_secs * 1000000UL;
}

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

static LONG
atls_wa_io_error(struct TlsConnection *conn, struct AtlsEngineState *st,
    LONG detail, int kind)
{
    st->ws_Broken = TRUE;
    conn->tc_LastBrErr = detail;
    if (kind == ATLS_WA_KIND_READ) {
        return ERROR_TLS_READ_FAILED;
    }
    if (kind == ATLS_WA_KIND_WRITE) {
        return ERROR_TLS_WRITE_FAILED;
    }
    return (detail == ATLS_WA_ERR_CONN_EOF) ? ERROR_TLS_HANDSHAKE
                                            : ERROR_TLS_IO;
}

static LONG
atls_wa_map_error(struct TlsConnection *conn, struct AtlsEngineState *st,
    LONG status, int kind)
{
    st->ws_Broken = TRUE;
    conn->tc_LastBrErr = st->ws_Detail;
    /* the alert that tells the server why, if there is one */
    (void)atls_wa_flush(conn, st);
    switch (status) {
    case ATLS_K_VERIFY:
        conn->tc_CertVerifyResult = st->ws_Detail;
        return ERROR_TLS_VERIFY;
    case ATLS_K_NOMEM:
        return ERROR_TLS_OUT_OF_MEMORY;
    case ATLS_K_BREAK:
        return ERROR_TLS_ABORTED;
    default:
        break;
    }
    if (kind == ATLS_WA_KIND_READ) {
        return ERROR_TLS_READ_FAILED;
    }
    if (kind == ATLS_WA_KIND_WRITE) {
        return ERROR_TLS_WRITE_FAILED;
    }
    return ERROR_TLS_HANDSHAKE;
}

/* The same for the calls TlsAttachSocket() makes */
static LONG
atls_wa_map_setup(struct TlsConnection *conn, struct AtlsEngineState *st,
    LONG status)
{
    conn->tc_LastBrErr = st->ws_Detail;
    switch (status) {
    case ATLS_K_OK:
        return 0;
    case ATLS_K_NOMEM:
        return ERROR_TLS_OUT_OF_MEMORY;
    case ATLS_K_BADHOST:
        return ERROR_TLS_INVALID_HANDLE;
    case ATLS_K_BREAK:
        return ERROR_TLS_ABORTED;
    default:
        return ERROR_TLS_PROTOCOL;
    }
}

/* ------------------------------------------------------------------ */
/* Running an operation                                                */
/* ------------------------------------------------------------------ */

/*
 * Do op until it has a result.  Returns 0 with the byte count in *count, or
 * an ERROR_TLS_* code.
 *
 * A handshake or a write is finished only when its last record has been
 * sent; until then a caller that waits for itself gets WANT_WRITE and calls
 * again.  ws_Credit remembers the bytes already encrypted, so that the
 * repeated TlsWrite() does not send them twice.
 *
 * A read goes ahead even if earlier output cannot be sent yet: the server
 * may be waiting for us to read before it reads on.
 */
static LONG
atls_wa_run(struct TlsConnection *conn, struct AtlsEngineState *st, ULONG op,
    int kind, APTR data, ULONG len, ULONG *budget, LONG timeout_code,
    ULONG *count)
{
    LONG status;
    LONG r;
    LONG rc;

    *count = 0;
    for (;;) {
        r = atls_wa_flush(conn, st);
        if (r == ATLS_WA_FLUSH_ERROR) {
            return atls_wa_io_error(conn, st, ATLS_WA_ERR_SEND_FAILED, kind);
        }
        if (r == ATLS_WA_FLUSH_BLOCKED && op != ATLS_K_OP_READ) {
            rc = atls_wa_wait_want(conn, TRUE, budget, timeout_code);
            if (rc != 0) {
                return rc;
            }
            continue;
        }
        if (op == ATLS_K_OP_HANDSHAKE && st->ws_HsDone) {
            return 0;
        }
        if (op == ATLS_K_OP_WRITE && st->ws_Credit != 0) {
            *count = (st->ws_Credit < len) ? st->ws_Credit : len;
            st->ws_Credit -= *count;
            return 0;
        }

        if (st->ws_NeedIn) {
            r = atls_wa_fill(conn, st);
            if (r == ATLS_WA_FILL_BLOCKED) {
                rc = atls_wa_wait_want(conn, FALSE, budget, timeout_code);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            if (r == ATLS_WA_FILL_EOF) {
                return atls_wa_io_error(conn, st, ATLS_WA_ERR_CONN_EOF, kind);
            }
            if (r == ATLS_WA_FILL_ERROR) {
                return atls_wa_io_error(conn, st, ATLS_WA_ERR_RECV_FAILED,
                    kind);
            }
            st->ws_NeedIn = FALSE;
        }

        status = atls_wa_call_step(st, op, data, len);
        switch (status) {
        case ATLS_K_OK:
            if (op == ATLS_K_OP_HANDSHAKE) {
                st->ws_HsDone = TRUE;
                break;
            }
            if (st->ws_Count == 0 || st->ws_Count > len) {
                return atls_wa_map_error(conn, st, ATLS_K_FAIL, kind);
            }
            if (op == ATLS_K_OP_WRITE) {
                st->ws_Credit = st->ws_Count;
                break;
            }
            *count = st->ws_Count;
            return 0;
        case ATLS_K_WANT_READ:
            break;
        case ATLS_K_WANT_WRITE:
            if (op == ATLS_K_OP_READ
                && atls_wa_flush(conn, st) == ATLS_WA_FLUSH_BLOCKED) {
                rc = atls_wa_wait_want(conn, TRUE, budget, timeout_code);
                if (rc != 0) {
                    return rc;
                }
            }
            break;
        default:
            return atls_wa_map_error(conn, st, status, kind);
        }
    }
}

/*
 * TlsGetPeerCert() data.  ws_Out is free here: the handshake is complete
 * only once everything in it has been sent.
 */
static LONG
atls_wa_fill_cert(struct TlsConnection *conn, struct AtlsEngineState *st)
{
    struct WasmArgs wa;
    STRPTR field[ATLS_K_PEER_FIELDS];
    ULONG at;
    LONG status;
    int i;

    atls_peer_cert_clear(conn);
    atls_wa_args(&wa, st->ws_Vm, atls_wa_fn_peer);
    wa.wa_Args[1] = ATLS_K_PEER;
    atls_wa_buf(&wa, 0, (APTR)st->ws_Out, ATLS_K_PEER, WAB_OUT, 0);
    atls_wa_buf(&wa, 1, (APTR)st->ws_Info, ATLS_K_INFO, WAB_OUT, 2);
    status = atls_wa_call(st, &wa);
    if (status != ATLS_K_OK) {
        return status;
    }
    if (st->ws_Count == 0 || st->ws_Count > ATLS_K_PEER) {
        return ATLS_K_OK;       /* no certificate to describe */
    }

    st->ws_Out[st->ws_Count - 1] = '\0';
    at = 0;
    for (i = 0; i < ATLS_K_PEER_FIELDS; i++) {
        field[i] = NULL;
        if (at < st->ws_Count) {
            if (st->ws_Out[at] != '\0') {
                field[i] = atls_strdup((STRPTR)(st->ws_Out + at));
            }
            while (st->ws_Out[at] != '\0') {
                at++;
            }
            at++;
        }
    }
    conn->tc_CertSubject = field[0];
    conn->tc_CertIssuer = field[1];
    conn->tc_CertCommonName = field[2];
    conn->tc_CertNotBefore = field[3];
    conn->tc_CertNotAfter = field[4];
    conn->tc_CertSerial = field[5];
    conn->tc_CertVerifyResult = st->ws_Detail;
    conn->tc_CertPresent = TRUE;
    return ATLS_K_OK;
}

/* ------------------------------------------------------------------ */
/* atls_engine_* interface                                             */
/* ------------------------------------------------------------------ */

static BOOL
atls_wa_find(ULONG *func, STRPTR name)
{
    *func = GetWasmFunc(atls_wa_module, name);
    return (BOOL)(*func != WASM_NOFUNC);
}

/* On failure InitLib calls atls_engine_expunge(), which undoes any part. */
LONG
atls_engine_libinit(struct AmiTlsBase *base)
{
    (void)base;
    atls_wa_pool = NULL;
    atls_wa_pool_count = 0;
    WarpBase = OpenLibrary((STRPTR)WARPNAME, WARP_VERSION);
    if (WarpBase == NULL) {
        return ERROR_TLS_NOT_IMPLEMENTED;
    }
    atls_wa_module = OpenWasmModule((APTR)AtlsWasmImage, AtlsWasmBytes);
    if (atls_wa_module == NULL) {
        return ERROR_TLS_OUT_OF_MEMORY;
    }
    if (!atls_wa_find(&atls_wa_fn_init, (STRPTR)"atls_k_init")
        || !atls_wa_find(&atls_wa_fn_trust, (STRPTR)"atls_k_trust")
        || !atls_wa_find(&atls_wa_fn_setup, (STRPTR)"atls_k_setup")
        || !atls_wa_find(&atls_wa_fn_step, (STRPTR)"atls_k_step")
        || !atls_wa_find(&atls_wa_fn_peer, (STRPTR)"atls_k_peer")
        || !atls_wa_find(&atls_wa_fn_reset, (STRPTR)"atls_k_reset")) {
        return ERROR_TLS_NOT_IMPLEMENTED;
    }
    if (!atls_wa_entropy_open()) {
        return ERROR_TLS_IO;
    }
    return 0;
}

/* No lock outlives a call, and live connections are counted by the base. */
BOOL
atls_engine_busy(struct AmiTlsBase *base)
{
    (void)base;
    return FALSE;
}

VOID
atls_engine_expunge(struct AmiTlsBase *base)
{
    atls_trust_global_clear(base);
    if (atls_wa_module != NULL) {
        CloseWasmModule(atls_wa_module);
        atls_wa_module = NULL;
    }
    if (WarpBase != NULL) {
        CloseLibrary(WarpBase);
        WarpBase = NULL;
    }
    atls_wa_entropy_close();
}

static ULONG
atls_wa_strlen(STRPTR s)
{
    ULONG n;

    n = 0;
    if (s != NULL) {
        while (s[n] != '\0') {
            n++;
        }
    }
    return n;
}

/* Get a context ready for the connection */
static LONG
atls_wa_start(struct TlsConnection *conn, struct AtlsEngineState *st,
    STRPTR host, BOOL verify)
{
    struct AtlsWaTrust *trust;
    STRPTR alpn;
    LONG status;
    LONG rc;

    trust = NULL;
    if (verify) {
        trust = atls_wa_trust_acquire(conn->tc_Context, &rc);
        if (trust == NULL) {
            return rc;
        }
    }
    st->ws_Vm = atls_wa_vm_get((trust != NULL) ? trust->at_Serial : 0);
    if (st->ws_Vm == NULL) {
        atls_wa_trust_release(trust);
        return ERROR_TLS_OUT_OF_MEMORY;
    }

    status = atls_wa_call_init(st);
    if (status == ATLS_K_OK && trust != NULL
        && st->ws_Vm->vm_TrustSerial != trust->at_Serial) {
        st->ws_Vm->vm_TrustSerial = 0;
        status = atls_wa_call_trust(st, trust);
        if (status == ATLS_K_OK) {
            st->ws_Vm->vm_TrustSerial = trust->at_Serial;
        } else if (status == ATLS_K_FAIL) {
            /* no certificate in the file: read it again next time */
            atls_wa_trust_forget(trust);
        }
    }
    atls_wa_trust_release(trust);
    if (status == ATLS_K_OK) {
        alpn = (conn->tc_Context != NULL) ? conn->tc_Context->tx_Alpn : NULL;
        status = atls_wa_call_setup(st, host, atls_wa_strlen(host), alpn,
            atls_wa_strlen(alpn), verify);
    }
    return atls_wa_map_setup(conn, st, status);
}

LONG
atls_engine_attach(struct TlsConnection *conn, LONG sock, STRPTR hostname,
    ULONG verify_mode)
{
    struct AtlsEngineState *st;
    STRPTR h;
    LONG rc;

    if (conn == NULL || sock < 0) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (conn->tc_Engine != NULL) {
        atls_engine_dispose(conn);
    }
    h = (hostname != NULL) ? hostname : conn->tc_Hostname;
    if (h == NULL || h[0] == '\0' || atls_wa_strlen(h) > ATLS_K_HOST_MAX) {
        return ERROR_TLS_INVALID_HANDLE;
    }

    st = (struct AtlsEngineState *)AllocVec(sizeof(*st),
        MEMF_PUBLIC | MEMF_CLEAR);
    if (st == NULL) {
        return ERROR_TLS_OUT_OF_MEMORY;
    }
    conn->tc_Engine = st;
    conn->tc_Sock = sock;
    atls_peer_cert_clear(conn);
    conn->tc_LastBrErr = 0;

    rc = atls_wa_start(conn, st, h, (BOOL)(verify_mode != ATSSL_VERIFY_NONE));
    if (rc != 0) {
        atls_engine_dispose(conn);
        return rc;
    }
    st->ws_Active = TRUE;
    conn->tc_HandshakeDone = FALSE;
    conn->tc_ShutdownDone = FALSE;
    conn->tc_LastError = 0;
    return 0;
}

LONG
atls_engine_handshake(struct TlsConnection *conn, ULONG timeout_secs)
{
    struct AtlsEngineState *st;
    ULONG budget;
    ULONG count;
    LONG status;
    LONG rc;

    if (conn == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->ws_Active || st->ws_Broken) {
        return ERROR_TLS_HANDSHAKE;
    }
    if (conn->tc_HandshakeDone) {
        return 0;
    }
    budget = atls_wa_budget(timeout_secs);
    rc = atls_wa_run(conn, st, ATLS_K_OP_HANDSHAKE, ATLS_WA_KIND_HANDSHAKE,
        NULL, 0, &budget, ERROR_TLS_CONNECT_TIMEOUT, &count);
    if (rc != 0) {
        return rc;
    }
    status = atls_wa_fill_cert(conn, st);
    if (status != ATLS_K_OK) {
        return atls_wa_map_error(conn, st, status, ATLS_WA_KIND_HANDSHAKE);
    }
    conn->tc_HandshakeDone = TRUE;
    conn->tc_LastError = 0;
    return 0;
}

LONG
atls_engine_read(struct TlsConnection *conn, APTR buf, ULONG len,
    ULONG timeout_secs)
{
    struct AtlsEngineState *st;
    ULONG budget;
    ULONG count;
    LONG rc;

    if (conn == NULL || buf == NULL || len == 0) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->ws_Active) {
        return ERROR_TLS_HANDSHAKE;
    }
    if (st->ws_Broken) {
        return ERROR_TLS_READ_FAILED;
    }
    /*
     * libraries/amitls.h promises a byte count below the ERROR_TLS_* range.
     * The rest of a larger record stays in the kernel for the next call.
     */
    if (len >= ERROR_TLS_NOT_IMPLEMENTED) {
        len = ERROR_TLS_NOT_IMPLEMENTED - 1;
    }
    budget = atls_wa_budget(timeout_secs);
    rc = atls_wa_run(conn, st, ATLS_K_OP_READ, ATLS_WA_KIND_READ, buf, len,
        &budget, ERROR_TLS_READ_TIMEOUT, &count);
    if (rc != 0) {
        return rc;
    }
    return (LONG)count;
}

LONG
atls_engine_write(struct TlsConnection *conn, APTR buf, ULONG len)
{
    struct AtlsEngineState *st;
    ULONG budget;
    ULONG chunk;
    ULONG count;
    ULONG done;
    LONG rc;

    if (conn == NULL || buf == NULL || len == 0) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->ws_Active) {
        return ERROR_TLS_HANDSHAKE;
    }
    if (!conn->tc_HandshakeDone) {
        rc = atls_engine_handshake(conn, 0);
        if (rc != 0) {
            return rc;
        }
    }
    if (st->ws_Broken) {
        return ERROR_TLS_WRITE_FAILED;
    }
    budget = atls_wa_budget(0);
    done = 0;
    while (done < len) {
        chunk = len - done;
        if (chunk > ATLS_K_WRITE_MAX) {
            chunk = ATLS_K_WRITE_MAX;
        }
        rc = atls_wa_run(conn, st, ATLS_K_OP_WRITE, ATLS_WA_KIND_WRITE,
            (APTR)((UBYTE *)buf + done), chunk, &budget,
            ERROR_TLS_WRITE_FAILED, &count);
        if (rc != 0) {
            if (atls_rc_is_want(rc) && done > 0) {
                return (LONG)done;
            }
            return rc;
        }
        done += count;
    }
    return (LONG)len;
}

ULONG
atls_engine_pending(struct TlsConnection *conn)
{
    struct AtlsEngineState *st;

    if (conn == NULL) {
        return 0;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->ws_Active || st->ws_Broken) {
        return 0;
    }
    return st->ws_Pending;
}

LONG
atls_engine_shutdown(struct TlsConnection *conn)
{
    if (conn == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (conn->tc_Engine != NULL) {
        /* as the other builds: no close_notify, the caller closes the fd */
        conn->tc_Engine->ws_Active = FALSE;
    }
    conn->tc_ShutdownDone = TRUE;
    return 0;
}

VOID
atls_engine_dispose(struct TlsConnection *conn)
{
    struct AtlsEngineState *st;

    if (conn == NULL) {
        return;
    }
    st = conn->tc_Engine;
    if (st != NULL) {
        atls_wa_vm_put(st);
        FreeVec(st);
        conn->tc_Engine = NULL;
    }
    conn->tc_HandshakeDone = FALSE;
    conn->tc_ShutdownDone = FALSE;
}

/*
 * ABI v2 inspector: the kernel passes out leaf subject/issuer/dates only
 * (atls_k_peer).  Full DER, SAN, fingerprint, and chain walk need the AC +
 * Mbed TLS build.
 */
ULONG
atls_engine_peer_cert_count(struct TlsConnection *conn)
{
    if (conn != NULL && conn->tc_CertPresent) {
        return 1;
    }
    return 0;
}

LONG
atls_engine_peer_cert_info(struct TlsConnection *conn, ULONG index,
    struct TlsPeerCertInfo *info)
{
    if (conn == NULL || info == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (!conn->tc_CertPresent || index != 0) {
        return ERROR_TLS_PROTOCOL;
    }
    atls_peer_cert_info_clear(info);
    info->tpi_Subject = atls_strdup(conn->tc_CertSubject);
    info->tpi_Issuer = atls_strdup(conn->tc_CertIssuer);
    info->tpi_CommonName = atls_strdup(conn->tc_CertCommonName);
    info->tpi_NotBefore = atls_strdup(conn->tc_CertNotBefore);
    info->tpi_NotAfter = atls_strdup(conn->tc_CertNotAfter);
    info->tpi_Serial = atls_strdup(conn->tc_CertSerial);
    info->tpi_VerifyResult = conn->tc_CertVerifyResult;
    info->tpi_Index = 0;
    return 0;
}

LONG
atls_engine_session_info(struct TlsConnection *conn, struct TlsSessionInfo *info)
{
    if (conn == NULL || info == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (!conn->tc_HandshakeDone) {
        return ERROR_TLS_PROTOCOL;
    }
    atls_session_info_clear(info);
    if (conn->tc_Hostname != NULL) {
        info->tsi_Hostname = atls_strdup(conn->tc_Hostname);
    }
    /* The kernel does not report protocol, cipher suite or ALPN names. */
    return 0;
}
