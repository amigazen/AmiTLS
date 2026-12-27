/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_mbedtls.c - Mbed TLS TLS client engine (AC build of amitls.library)
 *
 * The same atls_engine_* interface as atls_bearssl.c, with the same
 * caller-visible behaviour:
 *   - TlsAttachSocket() sets up the engine on the caller's TCP socket; the
 *     handshake runs in TlsHandshake() or, deferred, in the first TlsWrite();
 *   - a peer close (close_notify or EOF) is ERROR_TLS_READ_FAILED;
 *   - TlsShutdown() sends no close_notify (alerts are suppressed);
 *   - TlsGetCertVerifyDetail() returns the backend detail: after
 *     ERROR_TLS_VERIFY the Mbed TLS X.509 verify flags
 *     (MBEDTLS_X509_BADCERT_*), otherwise the last Mbed TLS error code.
 * Beyond BearSSL: TLS 1.3, ALPN (ATSA_ALPN, comma separated, e.g.
 * "h2,http/1.1"), TlsGetPeerCert(), and ABI v2 inspector APIs
 * (TlsGetPeerCertInfo / chain / TlsGetSessionInfo).
 *
 * Threading: Mbed TLS (PSA key store, RNG) is not reentrant, so every call
 * into it holds one library-wide semaphore.  Waiting for the socket happens
 * outside the lock: the BIO callbacks never block (they poll the socket and
 * return WANT_READ/WANT_WRITE), and the wait loop below uses WaitSelect on
 * the connection's own SocketBase.
 *
 * Stack: Mbed TLS runs on a per-connection stack of ATLS_MB_STACK bytes
 * (atls_stack.s, exec StackSwap), so callers with a small stack are safe.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/semaphores.h>
#include <exec/tasks.h>
#include <dos/dos.h>

#include <proto/exec.h>

#include <sys/socket.h>
#include <sys/errno.h>
#include <proto/bsdsocket.h>

#include <string.h>

#include <libraries/amitls.h>

#include "private/atls_internal.h"
#include "atls_socket.h"
#include "atls_trust.h"
#include "atls_mbedtls.h"

#include <psa/crypto.h>
#include <mbedtls/platform.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/error.h>
#include "x509_oid.h"

/* MBEDTLS_NET_C is not built; its codes are the conventional BIO errors. */
#define ATLS_MB_ERR_SEND_FAILED  (-0x004E)
#define ATLS_MB_ERR_RECV_FAILED  (-0x004C)

#define ATLS_MB_OP_SETUP      1
#define ATLS_MB_OP_HANDSHAKE  2
#define ATLS_MB_OP_READ       3
#define ATLS_MB_OP_WRITE      4
#define ATLS_MB_OP_FREE       5

#define ATLS_MB_KIND_HANDSHAKE 0
#define ATLS_MB_KIND_READ      1
#define ATLS_MB_KIND_WRITE     2

#define ATLS_MB_SLICE_US 1000000UL

struct AtlsMbReq
{
    struct TlsConnection *rq_Conn;
    LONG                  rq_Op;
    UBYTE                *rq_Buf;
    ULONG                 rq_Len;
};

static struct SignalSemaphore atls_mb_sema;
static BOOL atls_mb_psa_ready = FALSE;

VOID
atls_mb_lock(VOID)
{
    ObtainSemaphore(&atls_mb_sema);
}

VOID
atls_mb_unlock(VOID)
{
    ReleaseSemaphore(&atls_mb_sema);
}

/* ------------------------------------------------------------------ */
/* BIO callbacks (run with the lock held, on the engine stack)         */
/* ------------------------------------------------------------------ */

/*
 * All socket calls here go through the connection's own bsdsocket base
 * (the local SocketBase the pragmas pick up), never the library-global
 * SocketBase: every amitls entry point rebinds that global to its own
 * task's base, so another task calling in during a handshake step (whole
 * seconds of ECDHE) switched it under this one.  recv() then ran on the
 * other task's base -- a blocking read of a different socket with the
 * engine lock held (every TLS task hung) -- and SocketBaseTagList() pointed
 * the other base's errno at this connection's.  errno comes from Errno()
 * on the same base.
 */

/* errno is EWOULDBLOCK/EAGAIN for the base's last call */
static BOOL
atls_mb_would_block(struct Library *SocketBase)
{
    LONG e;

    e = Errno();
    return (BOOL)(e == EWOULDBLOCK || e == EAGAIN);
}

static int
atls_mb_send(void *ctx, const unsigned char *buf, size_t len)
{
    struct TlsConnection *conn;
    struct AtlsEngineState *st;
    struct Library *SocketBase;
    LONG r;

    conn = (struct TlsConnection *)ctx;
    st = conn->tc_Engine;
    SocketBase = conn->tc_SocketBase;
    if (conn->tc_Sock < 0 || st == NULL || SocketBase == NULL) {
        return ATLS_MB_ERR_SEND_FAILED;
    }
    if (st->mb_suppress_alerts && len >= 1 && buf[0] == 0x15) {
        return (int)len;    /* drop alert records after TlsShutdown */
    }
    if (len > 0x7FFFFFFFUL) {
        len = 0x7FFFFFFFUL;
    }
    r = send((LONG)conn->tc_Sock, (APTR)buf, (LONG)len, 0);
    if (r > 0) {
        return (int)r;
    }
    if (r < 0 && atls_mb_would_block(SocketBase)) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    st->mb_io_failed = 1;
    return ATLS_MB_ERR_SEND_FAILED;
}

static int
atls_mb_recv(void *ctx, unsigned char *buf, size_t len)
{
    struct TlsConnection *conn;
    struct AtlsEngineState *st;
    struct Library *SocketBase;
    fd_set fds;
    struct timeval tv;
    LONG r;

    conn = (struct TlsConnection *)ctx;
    st = conn->tc_Engine;
    SocketBase = conn->tc_SocketBase;
    if (conn->tc_Sock < 0 || st == NULL || SocketBase == NULL) {
        return ATLS_MB_ERR_RECV_FAILED;
    }
    if (!conn->tc_NonBlocking) {
        /* never block with the lock held: poll, let the caller wait */
        FD_ZERO(&fds);
        FD_SET((int)conn->tc_Sock, &fds);
        tv.tv_sec = 0;
        tv.tv_usec = 0;
        r = WaitSelect((int)conn->tc_Sock + 1, &fds, NULL, NULL, &tv, NULL);
        if (r == 0) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        if (r < 0) {
            st->mb_io_failed = 1;
            return ATLS_MB_ERR_RECV_FAILED;
        }
    }
    if (len > 0x7FFFFFFFUL) {
        len = 0x7FFFFFFFUL;
    }
    r = recv((LONG)conn->tc_Sock, (APTR)buf, (LONG)len, 0);
    if (r > 0) {
        return (int)r;
    }
    if (r == 0) {
        return 0;           /* EOF: Mbed TLS reports MBEDTLS_ERR_SSL_CONN_EOF */
    }
    if (atls_mb_would_block(SocketBase)) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    st->mb_io_failed = 1;
    return ATLS_MB_ERR_RECV_FAILED;
}

/* ------------------------------------------------------------------ */
/* Peer certificate details (TlsGetPeerCert)                           */
/* ------------------------------------------------------------------ */

static STRPTR
atls_mb_time_str(const mbedtls_x509_time *t)
{
    char buf[24];

    mbedtls_snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
        t->year, t->mon, t->day, t->hour, t->min, t->sec);
    return atls_strdup((STRPTR)buf);
}

/* The CN= value of a DN string from mbedtls_x509_dn_gets(). */
static STRPTR
atls_mb_cn(const char *dn)
{
    char buf[128];
    const char *p;
    int n;

    p = dn;
    while (*p != '\0') {
        if (p[0] == 'C' && p[1] == 'N' && p[2] == '=' &&
            (p == dn || p[-1] == ' ' || p[-1] == ',')) {
            p += 3;
            n = 0;
            while (*p != '\0' && *p != ',' && n < (int)sizeof(buf) - 1) {
                if (*p == '\\' && p[1] != '\0') {
                    p++;
                }
                buf[n++] = *p++;
            }
            buf[n] = '\0';
            return atls_strdup((STRPTR)buf);
        }
        p++;
    }
    return NULL;
}

static VOID
atls_mb_fill_cert(struct TlsConnection *conn, struct AtlsEngineState *st)
{
    const mbedtls_x509_crt *crt;
    char buf[256];

    atls_peer_cert_clear(conn);
    crt = mbedtls_ssl_get_peer_cert(&st->mb_ssl);
    if (crt == NULL) {
        return;
    }
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->subject) >= 0) {
        conn->tc_CertSubject = atls_strdup((STRPTR)buf);
        conn->tc_CertCommonName = atls_mb_cn(buf);
    }
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->issuer) >= 0) {
        conn->tc_CertIssuer = atls_strdup((STRPTR)buf);
    }
    if (mbedtls_x509_serial_gets(buf, sizeof(buf), &crt->serial) >= 0) {
        conn->tc_CertSerial = atls_strdup((STRPTR)buf);
    }
    conn->tc_CertNotBefore = atls_mb_time_str(&crt->valid_from);
    conn->tc_CertNotAfter = atls_mb_time_str(&crt->valid_to);
    conn->tc_CertVerifyResult = (LONG)mbedtls_ssl_get_verify_result(&st->mb_ssl);
    conn->tc_CertPresent = TRUE;
}

/* ------------------------------------------------------------------ */
/* Engine operations (on the engine stack, lock held)                  */
/* ------------------------------------------------------------------ */

static LONG
atls_mb_setup(struct TlsConnection *conn, struct AtlsEngineState *st)
{
    LONG rc;
    int r;

    if (!atls_mb_psa_ready) {
        if (psa_crypto_init() != PSA_SUCCESS) {
            return ERROR_TLS_PROTOCOL;
        }
        atls_mb_psa_ready = TRUE;
    }
    if (st->mb_verify != ATSSL_VERIFY_NONE) {
        st->mb_trust = atls_mb_trust_acquire(conn->tc_Context, &rc);
        if (st->mb_trust == NULL) {
            return rc;
        }
    }

    mbedtls_ssl_config_init(&st->mb_conf);
    st->mb_conf_init = 1;
    r = mbedtls_ssl_config_defaults(&st->mb_conf, MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (r != 0) {
        conn->tc_LastBrErr = r;
        return ERROR_TLS_PROTOCOL;
    }
    if (st->mb_verify == ATSSL_VERIFY_NONE) {
        mbedtls_ssl_conf_authmode(&st->mb_conf, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        mbedtls_ssl_conf_authmode(&st->mb_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&st->mb_conf,
            atls_mb_trust_chain(st->mb_trust), NULL);
    }
    if (st->mb_alpn[0] != NULL) {
        r = mbedtls_ssl_conf_alpn_protocols(&st->mb_conf, st->mb_alpn);
        if (r != 0) {
            conn->tc_LastBrErr = r;
            return ERROR_TLS_PROTOCOL;
        }
    }

    mbedtls_ssl_init(&st->mb_ssl);
    st->mb_ssl_init = 1;
    r = mbedtls_ssl_setup(&st->mb_ssl, &st->mb_conf);
    if (r != 0) {
        conn->tc_LastBrErr = r;
        return (r == MBEDTLS_ERR_SSL_ALLOC_FAILED) ? ERROR_TLS_OUT_OF_MEMORY
                                                   : ERROR_TLS_PROTOCOL;
    }
    r = mbedtls_ssl_set_hostname(&st->mb_ssl, (const char *)st->mb_host);
    if (r != 0) {
        conn->tc_LastBrErr = r;
        return ERROR_TLS_INVALID_HANDLE;
    }
    mbedtls_ssl_set_bio(&st->mb_ssl, conn, atls_mb_send, atls_mb_recv, NULL);
    return 0;
}

static VOID
atls_mb_free(struct AtlsEngineState *st)
{
    if (st->mb_ssl_init) {
        mbedtls_ssl_free(&st->mb_ssl);
        st->mb_ssl_init = 0;
    }
    if (st->mb_conf_init) {
        mbedtls_ssl_config_free(&st->mb_conf);
        st->mb_conf_init = 0;
    }
    atls_mb_trust_release(st->mb_trust);
    st->mb_trust = NULL;
}

static LONG
atls_mb_dispatch(APTR arg)
{
    struct AtlsMbReq *rq;
    struct TlsConnection *conn;
    struct AtlsEngineState *st;
    LONG r;

    rq = (struct AtlsMbReq *)arg;
    conn = rq->rq_Conn;
    st = conn->tc_Engine;
    r = 0;
    atls_mb_lock();
    st->mb_io_failed = 0;
    switch (rq->rq_Op) {
    case ATLS_MB_OP_SETUP:
        r = atls_mb_setup(conn, st);
        break;
    case ATLS_MB_OP_HANDSHAKE:
        r = (LONG)mbedtls_ssl_handshake(&st->mb_ssl);
        if (r == 0) {
            atls_mb_fill_cert(conn, st);
        }
        break;
    case ATLS_MB_OP_READ:
        r = (LONG)mbedtls_ssl_read(&st->mb_ssl, (unsigned char *)rq->rq_Buf,
            (size_t)rq->rq_Len);
        break;
    case ATLS_MB_OP_WRITE:
        r = (LONG)mbedtls_ssl_write(&st->mb_ssl,
            (const unsigned char *)rq->rq_Buf, (size_t)rq->rq_Len);
        break;
    case ATLS_MB_OP_FREE:
        atls_mb_free(st);
        break;
    default:
        break;
    }
    atls_mb_unlock();
    return r;
}

static LONG
atls_mb_run(struct TlsConnection *conn, LONG op, APTR buf, ULONG len)
{
    struct AtlsEngineState *st;
    struct AtlsMbReq rq;

    st = conn->tc_Engine;
    rq.rq_Conn = conn;
    rq.rq_Op = op;
    rq.rq_Buf = (UBYTE *)buf;
    rq.rq_Len = len;
    st->mb_sss.stk_Pointer = st->mb_sss.stk_Upper;
    return atls_stack_call(&st->mb_sss, atls_mb_dispatch, (APTR)&rq);
}

/* ------------------------------------------------------------------ */
/* Waiting (no lock) and error mapping                                 */
/* ------------------------------------------------------------------ */

/*
 * Wait until the socket is readable (or writable).  Returns >0 ready,
 * 0 timeout, -1 error, -2 break signal (ATBT_BREAKMASK).  Uses the
 * connection's SocketBase, not the global one another task may be using.
 */
static LONG
atls_mb_wait(struct TlsConnection *conn, BOOL for_write, ULONG micros)
{
    struct Library *SocketBase;
    fd_set fds;
    struct timeval tv;
    ULONG sigs;
    ULONG mask;
    LONG r;

    SocketBase = conn->tc_SocketBase;
    if (SocketBase == NULL || conn->tc_Sock < 0) {
        return -1;
    }
    FD_ZERO(&fds);
    FD_SET((int)conn->tc_Sock, &fds);
    tv.tv_sec = (long)(micros / 1000000UL);
    tv.tv_usec = (long)(micros % 1000000UL);
    mask = (TlsBase != NULL) ? TlsBase->atb_BreakMask : 0;
    sigs = mask;
    r = WaitSelect((int)conn->tc_Sock + 1, for_write ? NULL : &fds,
        for_write ? &fds : NULL, NULL, &tv, (mask != 0) ? &sigs : NULL);
    if (r == 0 && mask != 0 && (sigs & mask) != 0) {
        /* hand the break back to the caller's own checks */
        SetSignal(sigs & mask, sigs & mask);
        return -2;
    }
    return r;
}

static BOOL
atls_mb_is_want(LONG r)
{
    return (BOOL)(r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
}

static LONG
atls_mb_map_error(struct TlsConnection *conn, LONG r, int kind)
{
    struct AtlsEngineState *st;

    st = conn->tc_Engine;
    if (st != NULL) {
        st->mb_broken = 1;
    }
    if (r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED && st != NULL) {
        conn->tc_LastBrErr = (LONG)mbedtls_ssl_get_verify_result(&st->mb_ssl);
        conn->tc_CertVerifyResult = conn->tc_LastBrErr;
        return ERROR_TLS_VERIFY;
    }
    conn->tc_LastBrErr = r;
    if (r == MBEDTLS_ERR_SSL_ALLOC_FAILED
        || r == MBEDTLS_ERR_X509_ALLOC_FAILED
        || r == (LONG)PSA_ERROR_INSUFFICIENT_MEMORY) {
        return ERROR_TLS_OUT_OF_MEMORY;
    }
    if (r == ATLS_MB_ERR_SEND_FAILED || r == ATLS_MB_ERR_RECV_FAILED
        || (st != NULL && st->mb_io_failed)) {
        if (kind == ATLS_MB_KIND_READ) {
            return ERROR_TLS_READ_FAILED;
        }
        if (kind == ATLS_MB_KIND_WRITE) {
            return ERROR_TLS_WRITE_FAILED;
        }
        return ERROR_TLS_IO;
    }
    if (kind == ATLS_MB_KIND_READ) {
        return ERROR_TLS_READ_FAILED;
    }
    if (kind == ATLS_MB_KIND_WRITE) {
        return ERROR_TLS_WRITE_FAILED;
    }
    return ERROR_TLS_HANDSHAKE;
}

/*
 * Wait for the socket after a WANT result.  Returns 0 to retry, or an
 * ERROR_TLS_* code: WANT_* for callers that wait themselves, the timeout
 * code once *budget_us is spent.
 */
static LONG
atls_mb_wait_want(struct TlsConnection *conn, LONG r, ULONG *budget_us,
    LONG timeout_code)
{
    ULONG slice;
    LONG w;

    if (conn->tc_ExternalWait || conn->tc_NonBlocking) {
        return (r == MBEDTLS_ERR_SSL_WANT_WRITE) ? ERROR_TLS_WANT_WRITE
                                                 : ERROR_TLS_WANT_READ;
    }
    if (*budget_us == 0) {
        return timeout_code;
    }
    slice = (*budget_us < ATLS_MB_SLICE_US) ? *budget_us : ATLS_MB_SLICE_US;
    w = atls_mb_wait(conn, (BOOL)(r == MBEDTLS_ERR_SSL_WANT_WRITE), slice);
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
atls_mb_budget(ULONG timeout_secs)
{
    if (timeout_secs == 0) {
        timeout_secs = ATLS_MB_DEFAULT_TIMEOUT;
    }
    if (timeout_secs > 4000UL) {
        timeout_secs = 4000UL;  /* microseconds must fit a ULONG */
    }
    return timeout_secs * 1000000UL;
}

/* ------------------------------------------------------------------ */
/* atls_engine_* interface                                             */
/* ------------------------------------------------------------------ */

LONG
atls_engine_libinit(struct AmiTlsBase *base)
{
    (void)base;
    InitSemaphore(&atls_mb_sema);
    atls_mb_psa_ready = FALSE;
    return 0;
}

BOOL
atls_engine_busy(struct AmiTlsBase *base)
{
    (void)base;
    if (!AttemptSemaphore(&atls_mb_sema)) {
        return TRUE;
    }
    ReleaseSemaphore(&atls_mb_sema);
    return FALSE;
}

VOID
atls_engine_expunge(struct AmiTlsBase *base)
{
    atls_trust_global_clear(base);
    atls_mb_lock();
    if (atls_mb_psa_ready) {
        mbedtls_psa_crypto_free();
        atls_mb_psa_ready = FALSE;
    }
    atls_mb_platform_cleanup();
    atls_mb_unlock();
}

/* Split "h2,http/1.1" into the NULL-terminated list Mbed TLS keeps. */
static LONG
atls_mb_set_alpn(struct AtlsEngineState *st, STRPTR alpn)
{
    char *p;
    int n;

    if (alpn == NULL || alpn[0] == '\0') {
        return 0;
    }
    st->mb_alpn_buf = atls_strdup(alpn);
    if (st->mb_alpn_buf == NULL) {
        return ERROR_TLS_OUT_OF_MEMORY;
    }
    n = 0;
    p = (char *)st->mb_alpn_buf;
    while (*p != '\0' && n < ATLS_MB_ALPN_MAX) {
        while (*p == ' ' || *p == ',') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        st->mb_alpn[n++] = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        if (*p == ',') {
            *p++ = '\0';
        }
    }
    st->mb_alpn[n] = NULL;
    return 0;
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
    if (h == NULL || h[0] == '\0') {
        return ERROR_TLS_INVALID_HANDLE;
    }

    st = (struct AtlsEngineState *)AllocVec(sizeof(*st), MEMF_ANY | MEMF_CLEAR);
    if (st == NULL) {
        return ERROR_TLS_OUT_OF_MEMORY;
    }
    st->mb_stack = (UBYTE *)AllocVec(ATLS_MB_STACK, MEMF_ANY);
    st->mb_host = atls_strdup(h);
    if (st->mb_stack == NULL || st->mb_host == NULL) {
        FreeVec(st->mb_stack);
        atls_free_str(st->mb_host);
        FreeVec(st);
        return ERROR_TLS_OUT_OF_MEMORY;
    }
    st->mb_sss.stk_Lower = (APTR)st->mb_stack;
    st->mb_sss.stk_Upper = (ULONG)(st->mb_stack + ATLS_MB_STACK);
    st->mb_sss.stk_Pointer = (APTR)st->mb_sss.stk_Upper;
    st->mb_verify = verify_mode;

    conn->tc_Engine = st;
    conn->tc_Sock = sock;
    atls_peer_cert_clear(conn);
    conn->tc_LastBrErr = 0;

    rc = 0;
    if (conn->tc_Context != NULL) {
        rc = atls_mb_set_alpn(st, conn->tc_Context->tx_Alpn);
    }
    if (rc == 0) {
        rc = atls_mb_run(conn, ATLS_MB_OP_SETUP, NULL, 0);
    }
    if (rc != 0) {
        atls_engine_dispose(conn);
        return rc;
    }
    st->mb_active = 1;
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
    LONG r;
    LONG rc;

    if (conn == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->mb_active || st->mb_broken) {
        return ERROR_TLS_HANDSHAKE;
    }
    if (conn->tc_HandshakeDone) {
        return 0;
    }
    budget = atls_mb_budget(timeout_secs);
    for (;;) {
        r = atls_mb_run(conn, ATLS_MB_OP_HANDSHAKE, NULL, 0);
        if (r == 0) {
            conn->tc_HandshakeDone = TRUE;
            conn->tc_LastError = 0;
            return 0;
        }
        if (!atls_mb_is_want(r)) {
            return atls_mb_map_error(conn, r, ATLS_MB_KIND_HANDSHAKE);
        }
        rc = atls_mb_wait_want(conn, r, &budget, ERROR_TLS_CONNECT_TIMEOUT);
        if (rc != 0) {
            return rc;
        }
    }
}

LONG
atls_engine_read(struct TlsConnection *conn, APTR buf, ULONG len,
    ULONG timeout_secs)
{
    struct AtlsEngineState *st;
    ULONG budget;
    LONG r;
    LONG rc;

    if (conn == NULL || buf == NULL || len == 0) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->mb_active) {
        return ERROR_TLS_HANDSHAKE;
    }
    if (st->mb_broken) {
        return ERROR_TLS_READ_FAILED;
    }
    if (len > 0x7FFFFFFFUL) {
        len = 0x7FFFFFFFUL;
    }
    budget = atls_mb_budget(timeout_secs);
    for (;;) {
        r = atls_mb_run(conn, ATLS_MB_OP_READ, buf, len);
        if (r > 0) {
            return r;
        }
        if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY
            || r == MBEDTLS_ERR_SSL_CONN_EOF) {
            st->mb_broken = 1;
            conn->tc_LastBrErr = r;
            return ERROR_TLS_READ_FAILED;
        }
        if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            continue;
        }
        if (!atls_mb_is_want(r)) {
            return atls_mb_map_error(conn, r, ATLS_MB_KIND_READ);
        }
        rc = atls_mb_wait_want(conn, r, &budget, ERROR_TLS_READ_TIMEOUT);
        if (rc != 0) {
            return rc;
        }
    }
}

LONG
atls_engine_write(struct TlsConnection *conn, APTR buf, ULONG len)
{
    struct AtlsEngineState *st;
    ULONG budget;
    ULONG done;
    LONG r;
    LONG rc;

    if (conn == NULL || buf == NULL || len == 0) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->mb_active) {
        return ERROR_TLS_HANDSHAKE;
    }
    if (!conn->tc_HandshakeDone) {
        rc = atls_engine_handshake(conn, 0);
        if (rc != 0) {
            return rc;
        }
    }
    if (st->mb_broken) {
        return ERROR_TLS_WRITE_FAILED;
    }
    budget = atls_mb_budget(0);
    done = 0;
    while (done < len) {
        r = atls_mb_run(conn, ATLS_MB_OP_WRITE, (UBYTE *)buf + done, len - done);
        if (r > 0) {
            done += (ULONG)r;
            continue;
        }
        if (!atls_mb_is_want(r)) {
            return atls_mb_map_error(conn, r, ATLS_MB_KIND_WRITE);
        }
        rc = atls_mb_wait_want(conn, r, &budget, ERROR_TLS_WRITE_FAILED);
        if (rc != 0) {
            if (atls_rc_is_want(rc) && done > 0) {
                return (LONG)done;
            }
            return rc;
        }
    }
    return (LONG)len;
}

ULONG
atls_engine_pending(struct TlsConnection *conn)
{
    struct AtlsEngineState *st;
    ULONG n;

    if (conn == NULL) {
        return 0;
    }
    st = conn->tc_Engine;
    if (st == NULL || !st->mb_active || !st->mb_ssl_init) {
        return 0;
    }
    atls_mb_lock();
    n = (ULONG)mbedtls_ssl_get_bytes_avail(&st->mb_ssl);
    atls_mb_unlock();
    return n;
}

LONG
atls_engine_shutdown(struct TlsConnection *conn)
{
    struct AtlsEngineState *st;

    if (conn == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    st = conn->tc_Engine;
    if (st != NULL && st->mb_active) {
        /* as the BearSSL build: no close_notify, the caller closes the fd */
        st->mb_suppress_alerts = 1;
        st->mb_active = 0;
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
        st->mb_suppress_alerts = 1;
        if (st->mb_stack != NULL) {
            (void)atls_mb_run(conn, ATLS_MB_OP_FREE, NULL, 0);
            FreeVec(st->mb_stack);
        }
        atls_free_str(st->mb_host);
        atls_free_str(st->mb_alpn_buf);
        FreeVec(st);
        conn->tc_Engine = NULL;
    }
    conn->tc_HandshakeDone = FALSE;
    conn->tc_ShutdownDone = FALSE;
}

/* ------------------------------------------------------------------ */
/* Certificate inspector / session summary (ABI v2)                    */
/* ------------------------------------------------------------------ */

static const mbedtls_x509_crt *
atls_mb_peer_at(const mbedtls_ssl_context *ssl, ULONG index)
{
    const mbedtls_x509_crt *crt;
    ULONG i;

    crt = mbedtls_ssl_get_peer_cert(ssl);
    i = 0;
    while (crt != NULL && i < index) {
        crt = crt->next;
        i++;
    }
    return crt;
}

static STRPTR
atls_mb_san_str(const mbedtls_x509_crt *crt)
{
    const mbedtls_x509_sequence *cur;
    mbedtls_x509_subject_alternative_name san;
    ULONG need;
    ULONG used;
    STRPTR out;
    int ret;
    ULONG i;
    ULONG n;

    need = 1;
    cur = &crt->subject_alt_names;
    while (cur != NULL) {
        if (cur->buf.p != NULL && cur->buf.len > 0) {
            memset(&san, 0, sizeof(san));
            ret = mbedtls_x509_parse_subject_alt_name(&cur->buf, &san);
            if (ret == 0 && san.type == MBEDTLS_X509_SAN_DNS_NAME) {
                need += (ULONG)san.san.unstructured_name.len + 2;
            }
            if (ret == 0) {
                mbedtls_x509_free_subject_alt_name(&san);
            }
        }
        cur = cur->next;
    }
    if (need <= 1) {
        return NULL;
    }
    out = (STRPTR)AllocVec(need, MEMF_CLEAR);
    if (out == NULL) {
        return NULL;
    }
    used = 0;
    cur = &crt->subject_alt_names;
    while (cur != NULL) {
        if (cur->buf.p != NULL && cur->buf.len > 0) {
            memset(&san, 0, sizeof(san));
            ret = mbedtls_x509_parse_subject_alt_name(&cur->buf, &san);
            if (ret == 0 && san.type == MBEDTLS_X509_SAN_DNS_NAME) {
                n = (ULONG)san.san.unstructured_name.len;
                if (used > 0 && used + 2 < need) {
                    out[used++] = ',';
                    out[used++] = ' ';
                }
                for (i = 0; i < n && used + 1 < need; i++) {
                    out[used++] = (char)san.san.unstructured_name.p[i];
                }
            }
            if (ret == 0) {
                mbedtls_x509_free_subject_alt_name(&san);
            }
        }
        cur = cur->next;
    }
    out[used] = '\0';
    if (used == 0) {
        FreeVec(out);
        return NULL;
    }
    return out;
}

static STRPTR
atls_mb_fp_sha256(const mbedtls_x509_crt *crt)
{
    unsigned char hash[32];
    char hex[96];
    const mbedtls_md_info_t *md;
    ULONG i;
    ULONG o;
    static const char dig[] = "0123456789abcdef";

    md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL || crt->raw.p == NULL || crt->raw.len == 0) {
        return NULL;
    }
    if (mbedtls_md(md, crt->raw.p, crt->raw.len, hash) != 0) {
        return NULL;
    }
    o = 0;
    for (i = 0; i < 32; i++) {
        if (i > 0) {
            hex[o++] = ':';
        }
        hex[o++] = dig[(hash[i] >> 4) & 0x0f];
        hex[o++] = dig[hash[i] & 0x0f];
    }
    hex[o] = '\0';
    return atls_strdup((STRPTR)hex);
}

static STRPTR
atls_mb_key_alg(const mbedtls_x509_crt *crt)
{
    psa_key_type_t kt;

    kt = mbedtls_pk_get_key_type(&crt->pk);
    if (PSA_KEY_TYPE_IS_RSA(kt)) {
        return atls_strdup((STRPTR)"RSA");
    }
    if (PSA_KEY_TYPE_IS_ECC(kt)) {
        return atls_strdup((STRPTR)"ECC");
    }
    return atls_strdup((STRPTR)"UNKNOWN");
}

static LONG
atls_mb_fill_peer_info(struct TlsConnection *conn, struct AtlsEngineState *st,
    ULONG index, struct TlsPeerCertInfo *info)
{
    const mbedtls_x509_crt *crt;
    char buf[256];
    const char *sigdesc;
    APTR der;

    atls_peer_cert_info_clear(info);
    crt = atls_mb_peer_at(&st->mb_ssl, index);
    if (crt == NULL) {
        return ERROR_TLS_PROTOCOL;
    }

    info->tpi_Index = index;
    if (index == 0) {
        info->tpi_VerifyResult =
            (LONG)mbedtls_ssl_get_verify_result(&st->mb_ssl);
    } else {
        info->tpi_VerifyResult = 0;
    }

    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->subject) >= 0) {
        info->tpi_Subject = atls_strdup((STRPTR)buf);
        info->tpi_CommonName = atls_mb_cn(buf);
    }
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->issuer) >= 0) {
        info->tpi_Issuer = atls_strdup((STRPTR)buf);
    }
    if (mbedtls_x509_serial_gets(buf, sizeof(buf), &crt->serial) >= 0) {
        info->tpi_Serial = atls_strdup((STRPTR)buf);
    }
    info->tpi_NotBefore = atls_mb_time_str(&crt->valid_from);
    info->tpi_NotAfter = atls_mb_time_str(&crt->valid_to);
    info->tpi_SubjectAltNames = atls_mb_san_str(crt);

#if !defined(MBEDTLS_X509_REMOVE_INFO)
    sigdesc = NULL;
    if (mbedtls_x509_oid_get_sig_alg_desc(&crt->sig_oid, &sigdesc) == 0 &&
        sigdesc != NULL) {
        info->tpi_SignatureAlg = atls_strdup((STRPTR)sigdesc);
    }
#else
    (void)sigdesc;
#endif
    info->tpi_PublicKeyAlg = atls_mb_key_alg(crt);
    info->tpi_PublicKeyBits = (ULONG)mbedtls_pk_get_bitlen(&crt->pk);
    info->tpi_FingerprintSHA256 = atls_mb_fp_sha256(crt);

    if (crt->raw.p != NULL && crt->raw.len > 0) {
        der = AllocVec(crt->raw.len, MEMF_PUBLIC);
        if (der != NULL) {
            CopyMem(crt->raw.p, der, crt->raw.len);
            info->tpi_Der = der;
            info->tpi_DerLen = (ULONG)crt->raw.len;
        }
    }

    (void)conn;
    return 0;
}

ULONG
atls_engine_peer_cert_count(struct TlsConnection *conn)
{
    struct AtlsEngineState *st;
    const mbedtls_x509_crt *crt;
    ULONG n;

    if (conn == NULL || conn->tc_Engine == NULL || !conn->tc_HandshakeDone) {
        return 0;
    }
    st = conn->tc_Engine;
    if (!st->mb_ssl_init) {
        return 0;
    }
    atls_mb_lock();
    n = 0;
    crt = mbedtls_ssl_get_peer_cert(&st->mb_ssl);
    while (crt != NULL) {
        n++;
        crt = crt->next;
    }
    atls_mb_unlock();
    return n;
}

LONG
atls_engine_peer_cert_info(struct TlsConnection *conn, ULONG index,
    struct TlsPeerCertInfo *info)
{
    struct AtlsEngineState *st;
    LONG rc;

    if (conn == NULL || info == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (!conn->tc_HandshakeDone || conn->tc_Engine == NULL) {
        return ERROR_TLS_PROTOCOL;
    }
    st = conn->tc_Engine;
    if (!st->mb_ssl_init) {
        return ERROR_TLS_PROTOCOL;
    }
    atls_mb_lock();
    rc = atls_mb_fill_peer_info(conn, st, index, info);
    atls_mb_unlock();
    return rc;
}

LONG
atls_engine_session_info(struct TlsConnection *conn, struct TlsSessionInfo *info)
{
    struct AtlsEngineState *st;
    const char *proto;
    const char *suite;
    const char *alpn;

    if (conn == NULL || info == NULL) {
        return ERROR_TLS_INVALID_HANDLE;
    }
    if (!conn->tc_HandshakeDone || conn->tc_Engine == NULL) {
        return ERROR_TLS_PROTOCOL;
    }
    st = conn->tc_Engine;
    if (!st->mb_ssl_init) {
        return ERROR_TLS_PROTOCOL;
    }

    atls_session_info_clear(info);
    atls_mb_lock();
    proto = mbedtls_ssl_get_version(&st->mb_ssl);
    suite = mbedtls_ssl_get_ciphersuite(&st->mb_ssl);
    alpn = mbedtls_ssl_get_alpn_protocol(&st->mb_ssl);
    if (proto != NULL) {
        info->tsi_Protocol = atls_strdup((STRPTR)proto);
    }
    if (suite != NULL) {
        info->tsi_CipherSuite = atls_strdup((STRPTR)suite);
    }
    if (alpn != NULL) {
        info->tsi_Alpn = atls_strdup((STRPTR)alpn);
    }
    if (st->mb_host != NULL) {
        info->tsi_Hostname = atls_strdup(st->mb_host);
    } else if (conn->tc_Hostname != NULL) {
        info->tsi_Hostname = atls_strdup(conn->tc_Hostname);
    }
    atls_mb_unlock();
    return 0;
}
