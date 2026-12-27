/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * ATlsTest.c - Standalone amitls.library smoke / regression harness (SAS/C).
 *
 * Run after "smake install" and "smake headers" in Source/lib_source.
 *
 *   ATlsTest                    offline API tests only
 *   ATlsTest example.com        offline + HTTPS GET on port 443
 *
 *   ATlsTest -q example.com
 *       Quiet mode: only FAIL lines and the final summary.
 *
 *   ATlsTest -v example.com
 *       Verbose API trace (pointers, rc, errno, response snippet).
 *
 *   ATlsTest -ca testdata/atlstest-ca.pem example.com
 *       Live HTTPS with ATSSL_VERIFY_PEER (test CA will not verify real sites).
 *
 *   ATlsTest -verify -ca RAM:mozilla.pem example.com
 *       Live verified HTTPS using a real Mozilla-style CA bundle on disk.
 *
 *   ATlsTest -bench-only
 *       Benchmark PEM load, verify attach, and (with hostname) HTTPS handshake.
 *       Uses lowlevel.library/ElapsedTime() (V40).  Library build profile is
 *       printed from amitls.library IdString (cpu/opt/BearSSL levels).
 *
 *   ATlsTest -bench-only 5 example.com
 *       Five handshake iterations; optional -ca for VERIFY_PEER timing.
 *
 *   ATlsTest -bench-only -ca testdata/cacert.pem -verify example.com
 *       Handshake with certificate verification (same as -verify -ca).
 *
 *   ATlsTest www.example.com
 *       Offline suite + live GETs + Nami-shaped browser multi-fetch stress
 *       (sequential hops, keepalive pipeline, AvailMem between hops).
 *
 *   ATlsTest -browser-only www.example.com
 *       Browser multi-fetch only (skip offline + single-GET live) for faster
 *       crash iteration.  -browser skips the single-GET live suite but still
 *       runs offline unless combined with -browser-only.
 *
 * Offline tests cover:
 *   - Library OpenLib integrity (OpenCnt, IdString, NegSize/PosSize)
 *   - Nested OpenLibrary OpenCnt and CloseLibrary pairing
 *   - AvailMem before/after AllocMem churn (memlist sanity; Exec Alerts
 *     here if an earlier FreeMem/OpenLib smashed a heap header)
 *   - Engine attach that seeds entropy via AvailMem (catches the class of
 *     bug where OpenLib/__asm A6 was peeped to A0 and corrupted the list)
 *   - VERIFY_PEER without anchors, missing CA bundle I/O, PEM trust load
 *   - Deferred handshake (read before write), WANT_READ/WRITE rc semantics
 *   - Per-connection TlsGetLastError vs TlsError(), dual connection handles
 * With a hostname, live tests add wrong-CA verify failure and two parallel
 * VERIFY_NONE sessions.  -browser adds the Nami multi-fetch stress path.
 *
 * Redirect on Amiga: ATlsTest >RAM:ATlsTest.out
 */

#include <exec/types.h>
#include <exec/libraries.h>
#include <exec/memory.h>
#include <dos/dos.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <libraries/amitls.h>
#include <clib/compiler-specific.h>
#include <proto/exec.h>
#include <proto/dos.h>

#include <proto/amitls.h>
#include <proto/lowlevel.h>

/*
 * Optional full Nami stack: compile with DEFINE ATLS_TEST_USE_AMIHTTP=1 when
 * amihttp.library headers are on INCLUDE: (SDK/Examples smakefile notes).
 */
#ifdef ATLS_TEST_USE_AMIHTTP
#include <libraries/amihttp.h>
#include <proto/amihttp.h>
#endif

/* Must match private/atls_build.h ATLS_BR_EPOCH_DAYS (ATlsTest-only check). */
#ifndef ATLS_TEST_BR_EPOCH_DAYS
#define ATLS_TEST_BR_EPOCH_DAYS (719528UL + 2922UL)
#endif
#ifndef ATLS_TEST_BR_TICK_HZ
#define ATLS_TEST_BR_TICK_HZ 50UL
#endif

#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <libraries/bsdsocket.h>
#include <proto/bsdsocket.h>

int errno;
int h_errno;

/* Definitions in libbases.c (SAS/C #pragma libcall bases). */
extern struct Library *SocketBase;
extern struct Library *LowLevelBase;

static const char version_tag[] = "\0$VER: ATlsTest 1.4 (13.12.2026)";
static const char stack_cookie[] = "$STACK: 32768";

#define ATLS_TEST_HTTPS_PORT  443UL
#define ATLS_TEST_READ_MAX    4096UL

/* Live HTTPS read buffer (heap would also work; static avoids large stack frames). */
static UBYTE at_live_body[ATLS_TEST_READ_MAX];

#define ATLS_TEST_CA_REL      "testdata/atlstest-ca.pem"
#define ATLS_TEST_CA_RAM      "RAM:ATlsTest_ca.pem"
#define ATLS_TEST_CA_MISSING  "RAM:ATlsTest_no_such_ca.pem"
#define ATLS_TEST_CACERT_REL  "testdata/cacert.pem"

/* Self-signed test CA; also shipped as testdata/atlstest-ca.pem */
static const char atlstest_ca_pem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICsjCCAZoCCQCMB6bA/t5kGDANBgkqhkiG9w0BAQsFADAbMRkwFwYDVQQDDBBB\n"
    "VGxzVGVzdCBUZXN0IENBMB4XDTI2MDYyNDE3NDgxNFoXDTM2MDYyMTE3NDgxNFow\n"
    "GzEZMBcGA1UEAwwQQVRsc1Rlc3QgVGVzdCBDQTCCASIwDQYJKoZIhvcNAQEBBQAD\n"
    "ggEPADCCAQoCggEBAL+BM8wEKSoRfrgr0l9yFIu+lL2omqI3O4KPLxZyFDzXuPlW\n"
    "RUi2k7Q2IcHNoAvYYbgA8Z/pbccP+42iVnponkebJXcpq6As95cvCE0qbYrvq8g1\n"
    "9bZ+n282OO2RdTX0M59sNfkgarVOu5S1gG7ZWIM83nUSuNT5hx9eeJniQO6cx0j6\n"
    "73PsLJwSnlhGuXK45qo2ZzRP8hpgE4j04vPFoIO0OgdKYuSCncNDr2hLWX0LJXYG\n"
    "wp6CnIl0mbgsT+fC9LmidQetoEqlW1BMC+ndQzVDgFi23ys3P5FFWr1OjZPDRpQe\n"
    "7go34mUaD+HPCwjZ1QNKstbyXX7h0vowQ2wErUcCAwEAATANBgkqhkiG9w0BAQsF\n"
    "AAOCAQEAAxw98W48Qd/VaRugrzQP++Ru3KUih5h9fFvMZTJ7x84wSKVM5y/bdvL4\n"
    "czcOVkPYg/mT/XHfEOT59/h4YN0SpjLm1TfTgTVqXHAwumqB606knuYvfIW0XwIu\n"
    "SS28rSvI1Y2ZOdgeAAOsqTxytJI+QkmLc2F1Ys0kSjNdvJW+yXYWgTx/0QazRqwI\n"
    "SlYWIoALR69g1QiSDP1cAV3adOI87xytBylnzRIRsncLTxzeomRuv99OvFyP+u4Z\n"
    "yj9gSb8mCMKi0zTLBt+yzLP/WEj/oK4rToCRbSUmfiA1NE0BX+404uGZrpKDnykm\n"
    "SjzKeV0MI9htQ/Idvt7qPMehFTg0Gg==\n"
    "-----END CERTIFICATE-----\n";

static BOOL
at_tls_ok(LONG rc)
{
    if (rc > 0 && rc < ERROR_TLS_NOT_IMPLEMENTED) {
        return TRUE;
    }
    return FALSE;
}

static BOOL
at_tls_want(LONG rc)
{
    if (rc == ERROR_TLS_WANT_READ || rc == ERROR_TLS_WANT_WRITE) {
        return TRUE;
    }
    return FALSE;
}

static ULONG at_pass;
static ULONG at_fail;
static ULONG at_step_id;
static int at_errno_slot;
static BOOL at_quiet;
static BOOL at_verbose;
static BOOL at_bench_mode;
static BOOL at_bench_only;
static ULONG at_bench_iters;
static BOOL at_browser_mode;
static BOOL at_browser_only;
static BOOL at_test_socket_open;
static STRPTR at_ca_path;
static BOOL at_live_verify;

/* lowlevel.library/ElapsedTime (V40) — see NDK Autodocs/lowlevel.doc */
static struct EClockVal at_et_ctx;

static BOOL at_file_exists(STRPTR path);
static BOOL at_install_test_ca(VOID);
static STRPTR at_test_ca_path(VOID);
static VOID at_clear_base_ca_path(VOID);
static BOOL at_ensure_task_attached(VOID);
static BOOL at_ensure_test_socket(VOID);
static struct TlsContext *at_new_context_verify_ca(ULONG verify, STRPTR ca_path);
static LONG at_attach_socket(struct TlsConnection *conn, LONG sock, STRPTR hostname,
    ULONG verify, BOOL nonblocking);
static STRPTR at_normalize_host(STRPTR in, char *buf, ULONG buflen);
static BOOL at_tcp_connect(STRPTR host, ULONG port, LONG *out_sock);
static VOID at_dbg(STRPTR fmt, ...);

static VOID
at_flush(VOID)
{
    Flush(Output());
}

static VOID
at_et_init(VOID)
{
    if (LowLevelBase != NULL) {
        return;
    }
    LowLevelBase = OpenLibrary((STRPTR)"lowlevel.library", 40);
    if (LowLevelBase == NULL) {
        return;
    }
    at_et_ctx.ev_hi = 0UL;
    at_et_ctx.ev_lo = 0UL;
    (void)ElapsedTime(&at_et_ctx);
}

static VOID
at_et_fini(VOID)
{
    if (LowLevelBase != NULL) {
        CloseLibrary(LowLevelBase);
        LowLevelBase = NULL;
    }
}

static VOID
at_et_reset(VOID)
{
    if (LowLevelBase == NULL) {
        return;
    }
    at_et_ctx.ev_hi = 0UL;
    at_et_ctx.ev_lo = 0UL;
    (void)ElapsedTime(&at_et_ctx);
}

static ULONG
at_et_delta_ms(VOID)
{
    ULONG et;
    ULONG sec;
    ULONG frac;

    if (LowLevelBase == NULL) {
        return 0UL;
    }
    et = ElapsedTime(&at_et_ctx);
    sec = (et >> 16) & 0xFFFFUL;
    frac = et & 0xFFFFUL;
    return (sec * 1000UL) + ((frac * 1000UL) / 65536UL);
}

static VOID
at_bench_printf(STRPTR fmt, ...)
{
    char buf[512];
    va_list ap;

    va_start(ap, fmt);
    vsprintf(buf, (const char *)fmt, ap);
    va_end(ap);
    Printf("%s", buf);
    at_flush();
}

static VOID
at_bench_report(STRPTR name, STRPTR host, ULONG iters, ULONG total_ms,
    ULONG min_ms, ULONG max_ms)
{
    ULONG avg;
    STRPTR host_label;

    if (iters == 0UL) {
        return;
    }
    host_label = host;
    if (host_label == NULL || host_label[0] == '\0') {
        host_label = (STRPTR)"(none)";
    }
    avg = (total_ms + (iters / 2UL)) / iters;
    at_bench_printf(
        "ATlsBench: %s host=%s iterations=%lu total_ms=%lu avg_ms=%lu min_ms=%lu max_ms=%lu\n",
        name, (char *)host_label, (unsigned long)iters, (unsigned long)total_ms,
        (unsigned long)avg, (unsigned long)min_ms, (unsigned long)max_ms);
}

static VOID
at_bench_report_one(STRPTR name, ULONG ms, STRPTR detail)
{
    if (detail != NULL && detail[0] != '\0') {
        at_bench_printf("ATlsBench: %s ms=%lu (%s)\n",
            name, (unsigned long)ms, detail);
    } else {
        at_bench_printf("ATlsBench: %s ms=%lu\n",
            name, (unsigned long)ms);
    }
}

static STRPTR
at_bench_resolve_ca(VOID)
{
    if (at_ca_path != NULL && at_ca_path[0] != '\0'
        && at_file_exists(at_ca_path)) {
        return at_ca_path;
    }
    if (at_file_exists((STRPTR)ATLS_TEST_CACERT_REL)) {
        return (STRPTR)ATLS_TEST_CACERT_REL;
    }
    return at_test_ca_path();
}

static ULONG
at_bench_ca_load_ms(STRPTR ca_path, BOOL cold)
{
    struct TlsContext *ctx;
    ULONG ms;

    if (ca_path == NULL || ca_path[0] == '\0') {
        return 0UL;
    }
    if (cold) {
        at_clear_base_ca_path();
        TlsClearTrustedCerts();
    }
    if (!at_ensure_task_attached()) {
        return 0UL;
    }
    at_et_reset();
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER, ca_path);
    ms = at_et_delta_ms();
    if (ctx != NULL) {
        DisposeTlsContext(ctx);
    }
    TlsTaskDetach();
    return ms;
}

static ULONG
at_bench_verify_attach_ms(STRPTR ca_path)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    ULONG ms;
    LONG rc;

    if (ca_path == NULL || ca_path[0] == '\0') {
        return 0UL;
    }
    if (!at_ensure_task_attached()) {
        return 0UL;
    }
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER, ca_path);
    if (ctx == NULL) {
        TlsTaskDetach();
        return 0UL;
    }
    conn = NewTlsConnection(ctx);
    if (conn == NULL) {
        DisposeTlsContext(ctx);
        TlsTaskDetach();
        return 0UL;
    }
    at_et_reset();
    rc = at_attach_socket(conn, 1, (STRPTR)"bench.local",
        ATSSL_VERIFY_PEER, FALSE);
    ms = at_et_delta_ms();
    if (rc != 0) {
        at_dbg("bench verify attach rc=%ld", (long)rc);
    }
    DisposeTlsConnection(conn);
    DisposeTlsContext(ctx);
    TlsTaskDetach();
    return ms;
}

/*
 * Time from TlsAttachSocketA through first TlsWrite that completes the TLS
 * handshake (dummy GET).  Returns elapsed ms; sets *out_rc to TlsWrite rc.
 */
static ULONG
at_bench_handshake_ms(STRPTR host_arg, ULONG verify, STRPTR ca_path, LONG *out_rc)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    char hostbuf[256];
    STRPTR host;
    char req[256];
    LONG sock;
    LONG rc;
    ULONG ms;

    if (out_rc != NULL) {
        *out_rc = ERROR_TLS_IO;
    }
    host = at_normalize_host(host_arg, hostbuf, (ULONG)sizeof(hostbuf));
    if (host[0] == '\0') {
        return 0UL;
    }
    if (verify != ATSSL_VERIFY_NONE
        && (ca_path == NULL || ca_path[0] == '\0' || !at_file_exists(ca_path))) {
        return 0UL;
    }
    if (!at_ensure_test_socket()) {
        return 0UL;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock)) {
        return 0UL;
    }
    if (!at_ensure_task_attached()) {
        CloseSocket(sock);
        return 0UL;
    }

    ctx = NULL;
    if (ca_path != NULL && ca_path[0] != '\0') {
        ctx = at_new_context_verify_ca(verify, ca_path);
        if (ctx == NULL) {
            CloseSocket(sock);
            TlsTaskDetach();
            return 0UL;
        }
        conn = NewTlsConnection(ctx);
    } else {
        conn = NewTlsConnection(NULL);
    }
    if (conn == NULL) {
        if (ctx != NULL) {
            DisposeTlsContext(ctx);
        }
        CloseSocket(sock);
        TlsTaskDetach();
        return 0UL;
    }

    rc = at_attach_socket(conn, sock, host, verify, FALSE);
    if (rc != 0) {
        CloseSocket(sock);
        DisposeTlsConnection(conn);
        if (ctx != NULL) {
            DisposeTlsContext(ctx);
        }
        TlsTaskDetach();
        if (out_rc != NULL) {
            *out_rc = rc;
        }
        return 0UL;
    }

    sprintf(req, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", (char *)host);
    at_et_reset();
    rc = TlsWrite(conn, (APTR)req, (ULONG)strlen(req));
    ms = at_et_delta_ms();

    TlsShutdown(conn);
    CloseSocket(sock);
    DisposeTlsConnection(conn);
    if (ctx != NULL) {
        DisposeTlsContext(ctx);
    }
    TlsTaskDetach();

    if (out_rc != NULL) {
        *out_rc = rc;
    }
    return ms;
}

static VOID
at_bench_handshake_loop(STRPTR name, STRPTR host, ULONG verify, STRPTR ca_path)
{
    ULONG i;
    ULONG total;
    ULONG min_ms;
    ULONG max_ms;
    ULONG ms;
    LONG rc;
    ULONG ok;

    total = 0UL;
    min_ms = 0xFFFFFFFFUL;
    max_ms = 0UL;
    ok = 0UL;
    for (i = 0; i < at_bench_iters; i++) {
        rc = 0;
        ms = at_bench_handshake_ms(host, verify, ca_path, &rc);
        if (ms == 0UL && !at_tls_ok(rc)) {
            at_bench_printf("ATlsBench: %s host=%s iter=%lu failed rc=%ld\n",
                name, (char *)host, (unsigned long)(i + 1UL), (long)rc);
            continue;
        }
        ok++;
        total += ms;
        if (ms < min_ms) {
            min_ms = ms;
        }
        if (ms > max_ms) {
            max_ms = ms;
        }
    }
    if (ok == 0UL) {
        at_bench_printf("ATlsBench: %s host=%s FAILED (no successful iterations)\n",
            name, (char *)host);
        return;
    }
    at_bench_report(name, host, ok, total, min_ms, max_ms);
}

static VOID
at_run_bench(STRPTR live_host)
{
    STRPTR ca_path;
    ULONG ms;
    char detail[160];
    char hostbuf[256];
    STRPTR host;

    at_et_init();
    if (LowLevelBase == NULL) {
        at_bench_printf("ATlsBench: lowlevel.library not available (need V40+)\n");
        return;
    }

    if (TlsBase != NULL && TlsBase->lib_IdString != NULL) {
        at_bench_printf("ATlsBench: library=%s\n", TlsBase->lib_IdString);
    } else {
        at_bench_printf("ATlsBench: library=(unknown)\n");
    }

    if (!at_install_test_ca()) {
        at_bench_printf("ATlsBench: (test CA install to RAM: failed; try testdata/)\n");
    }

    ca_path = at_bench_resolve_ca();
    if (ca_path != NULL) {
        sprintf(detail, "cold ca=%s", (char *)ca_path);
        ms = at_bench_ca_load_ms(ca_path, TRUE);
        at_bench_report_one((STRPTR)"ca_bundle_load_cold", ms, (STRPTR)detail);

        sprintf(detail, "warm ca=%s", (char *)ca_path);
        ms = at_bench_ca_load_ms(ca_path, FALSE);
        at_bench_report_one((STRPTR)"ca_bundle_load_warm", ms, (STRPTR)detail);

        sprintf(detail, "ca=%s", (char *)ca_path);
        ms = at_bench_verify_attach_ms(ca_path);
        at_bench_report_one((STRPTR)"verify_peer_attach", ms, (STRPTR)detail);
    } else {
        at_bench_printf("ATlsBench: (skip CA benchmarks; no PEM bundle found)\n");
    }

    if (live_host != NULL && live_host[0] != '\0') {
        host = at_normalize_host(live_host, hostbuf, (ULONG)sizeof(hostbuf));
        if (host[0] == '\0') {
            at_bench_printf("ATlsBench: (skip live handshake; invalid host)\n");
        } else {
            at_bench_printf("ATlsBench: host=%s iterations=%lu\n",
                (char *)host, (unsigned long)at_bench_iters);
            at_bench_handshake_loop((STRPTR)"handshake_verify_none",
                host, ATSSL_VERIFY_NONE, NULL);
            if (at_live_verify && ca_path != NULL) {
                sprintf(detail, "host=%s ca=%s", (char *)host, (char *)ca_path);
                at_bench_printf("ATlsBench: handshake_verify_peer (%s)\n", detail);
                at_bench_handshake_loop((STRPTR)"handshake_verify_peer",
                    host, ATSSL_VERIFY_PEER, ca_path);
            } else if (ca_path != NULL) {
                at_bench_printf(
                    "ATlsBench: (skip handshake_verify_peer; use -verify -ca)\n");
            }
        }
    } else {
        at_bench_printf(
            "ATlsBench: (skip live handshake; pass hostname on command line)\n");
    }

    at_et_fini();
}

static VOID
at_printf(STRPTR fmt, ...)
{
    char buf[512];
    va_list ap;

    va_start(ap, fmt);
    vsprintf(buf, (const char *)fmt, ap);
    va_end(ap);
    Printf("%s", buf);
    at_flush();
}

static VOID
at_log(STRPTR msg)
{
    if (!at_quiet) {
        at_printf("ATlsTest:     %s\n", msg);
    }
}

static VOID
at_dbg(STRPTR fmt, ...)
{
    char buf[512];
    va_list ap;

    if (!at_verbose) {
        return;
    }
    va_start(ap, fmt);
    vsprintf(buf, (const char *)fmt, ap);
    va_end(ap);
    at_printf("ATlsTest:     %s\n", buf);
}

static VOID
at_step(STRPTR step)
{
    at_step_id++;
    if (!at_quiet) {
        at_printf("ATlsTest[%04lu] %s\n", (unsigned long)at_step_id, step);
    }
}

static VOID
at_log_tls(STRPTR where)
{
    LONG code;
    STRPTR msg;
    char buf[128];

    code = TlsError();
    msg = TlsGetErrorString(code);
    if (msg == NULL) {
        msg = (STRPTR)"?";
    }
    sprintf(buf, "%s: TlsError()=%ld (%s) errno_slot=%ld",
        where, (long)code, (char *)msg, (long)at_errno_slot);
    if (at_quiet) {
        at_printf("ATlsTest:     %s\n", buf);
    } else {
        at_log((STRPTR)buf);
    }
}

static VOID
at_note(STRPTR name, BOOL ok, STRPTR detail)
{
    if (ok) {
        at_pass++;
        if (!at_quiet) {
            at_printf("ATlsTest: PASS %s", name);
            if (detail != NULL && detail[0] != '\0') {
                at_printf(" (%s)", detail);
            }
            at_printf("\n");
        }
    } else {
        at_fail++;
        at_printf("ATlsTest: FAIL %s", name);
        if (detail != NULL && detail[0] != '\0') {
            at_printf(" (%s)", detail);
        }
        at_printf("\n");
    }
}

static VOID
at_note_code(STRPTR name, LONG code)
{
    char buf[96];
    STRPTR msg;

    msg = TlsGetErrorString(code);
    if (msg == NULL) {
        msg = (STRPTR)"?";
    }
    sprintf(buf, "rc=%ld %s", (long)code, (char *)msg);
    at_log_tls(name);
    at_note(name, FALSE, (STRPTR)buf);
}

static STRPTR
at_br_x509_err_name(LONG brerr)
{
    switch (brerr) {
    case 27:
        return (STRPTR)"BAD_SIGNATURE";
    case 48:
        return (STRPTR)"X509_BAD_TIME";
    case 52:
        return (STRPTR)"X509_BAD_SIGNATURE";
    case 54:
        return (STRPTR)"X509_EXPIRED";
    case 56:
        return (STRPTR)"X509_BAD_SERVER_NAME";
    case 62:
        return (STRPTR)"X509_NOT_TRUSTED";
    default:
        return NULL;
    }
}

static VOID
at_log_system_date(VOID)
{
    struct DateStamp ds;
    char buf[128];
    ULONG year;
    ULONG bear_day;
    ULONG bear_sec;

    DateStamp(&ds);
    year = 1978UL + (ds.ds_Days / 365UL);
    bear_day = ATLS_TEST_BR_EPOCH_DAYS + (ULONG)ds.ds_Days;
    bear_sec = (ULONG)ds.ds_Minute * 60UL
        + (ULONG)ds.ds_Tick / ATLS_TEST_BR_TICK_HZ;
    sprintf(buf,
        "DateStamp ds_Days=%lu ds_Minute=%lu ds_Tick=%lu (~year %lu)",
        (unsigned long)ds.ds_Days, (unsigned long)ds.ds_Minute,
        (unsigned long)ds.ds_Tick, (unsigned long)year);
    at_log((STRPTR)buf);
    sprintf(buf,
        "BearSSL validation day=%lu sec=%lu (ep %lu; want ep722450 day~740159 Jun26)",
        (unsigned long)bear_day, (unsigned long)bear_sec,
        (unsigned long)ATLS_TEST_BR_EPOCH_DAYS);
    at_log((STRPTR)buf);
    if (bear_day < 740000UL && ds.ds_Days > 17000UL) {
        at_log((STRPTR)"WARN: validation day too low -> wrong epoch (722084?)");
    }
}

static VOID
at_note_verify_fail(struct TlsConnection *conn, STRPTR name, LONG rc)
{
    char buf[128];
    LONG brerr;
    STRPTR brname;
    STRPTR msg;

    brerr = TlsGetCertVerifyDetail(conn);
    brname = at_br_x509_err_name(brerr);
    msg = TlsGetErrorString(rc);
    if (msg == NULL) {
        msg = (STRPTR)"?";
    }
    at_log_system_date();
    if (brname != NULL) {
        sprintf(buf, "rc=%ld %s BearSSL brerr=%ld (%s)",
            (long)rc, (char *)msg, (long)brerr, (char *)brname);
    } else if (brerr != 0) {
        sprintf(buf, "rc=%ld %s BearSSL brerr=%ld",
            (long)rc, (char *)msg, (long)brerr);
    } else {
        sprintf(buf, "rc=%ld %s (no BearSSL brerr recorded)",
            (long)rc, (char *)msg);
    }
    at_log_tls(name);
    at_note(name, FALSE, (STRPTR)buf);
}

static BOOL
at_open_libs(VOID)
{
    ULONG free_mem;
    ULONG largest;

    at_step("OpenLibrary(amitls.library)");
    TlsBase = OpenLibrary((STRPTR)AMITLSNAME, AMITLSVERSION);
    at_dbg("TlsBase=%08lx OpenCnt=%u", (unsigned long)TlsBase,
        TlsBase != NULL ? (unsigned)TlsBase->lib_OpenCnt : 0U);
    if (TlsBase == NULL) {
        at_note("OpenLibrary(amitls.library)", FALSE, (STRPTR)"not found");
        return FALSE;
    }
    /*
     * OpenLib must return the real library base in D0 and bump OpenCnt on
     * that node.  An __asm A6->A0 peep left OpenLib writing through A0; when
     * A0 was not the lib, OpenCnt landed in foreign memory and D0 was junk.
     */
    if (TlsBase->lib_OpenCnt < 1) {
        at_note("OpenLibrary(amitls.library)", FALSE, (STRPTR)"OpenCnt<1");
        CloseLibrary(TlsBase);
        TlsBase = NULL;
        return FALSE;
    }
    /*
     * Walk Exec's free list immediately after OpenLib.  A smashed MemChunk
     * from a bad OpenCnt store Alerts here before any TLS LVO runs.
     */
    free_mem = AvailMem(MEMF_ANY);
    largest = AvailMem(MEMF_ANY | MEMF_LARGEST);
    at_dbg("AvailMem after OpenLib free=%lu largest=%lu",
        (unsigned long)free_mem, (unsigned long)largest);
    if (free_mem == 0UL || largest == 0UL || largest > free_mem) {
        at_note("AvailMem after OpenLib", FALSE, (STRPTR)"corrupt/empty");
        CloseLibrary(TlsBase);
        TlsBase = NULL;
        return FALSE;
    }
    if (TlsBase->lib_IdString != NULL) {
        at_log(TlsBase->lib_IdString);
    }
    at_note("OpenLibrary(amitls.library)", TRUE, NULL);
    return TRUE;
}

static VOID
at_socket_configure_errno(VOID)
{
    struct TagItem tags[3];

    if (SocketBase == NULL) {
        return;
    }
    tags[0].ti_Tag = SBTM_SETVAL(SBTC_ERRNOPTR(sizeof(int)));
    tags[0].ti_Data = (ULONG)&at_errno_slot;
    tags[1].ti_Tag = SBTM_SETVAL(SBTC_HERRNOLONGPTR);
    tags[1].ti_Data = (ULONG)&h_errno;
    tags[2].ti_Tag = TAG_END;
    SocketBaseTagList(tags);
}

static BOOL
at_ensure_test_socket(VOID)
{
    if (SocketBase != NULL) {
        at_dbg("SocketBase already %08lx", (unsigned long)SocketBase);
        return TRUE;
    }

    at_step("OpenLibrary(bsdsocket.library)");
    SocketBase = OpenLibrary((STRPTR)"bsdsocket.library", 4);
    at_dbg("SocketBase=%08lx", (unsigned long)SocketBase);
    if (SocketBase == NULL) {
        at_note("OpenLibrary(bsdsocket.library)", FALSE, (STRPTR)"not found");
        return FALSE;
    }
    at_test_socket_open = TRUE;
    at_socket_configure_errno();
    at_note("OpenLibrary(bsdsocket.library)", TRUE, NULL);
    return TRUE;
}

static VOID
at_close_libs(VOID)
{
    if (SocketBase != NULL && at_test_socket_open) {
        CloseLibrary(SocketBase);
        SocketBase = NULL;
        at_test_socket_open = FALSE;
    }
    if (TlsBase != NULL) {
        CloseLibrary(TlsBase);
        TlsBase = NULL;
    }
}

static BOOL
at_ensure_task_attached(VOID)
{
    LONG rc;

    if (!at_ensure_test_socket()) {
        return FALSE;
    }
    at_errno_slot = 0;
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    if (rc != 0) {
        at_note_code("TlsTaskAttach", rc);
        return FALSE;
    }
    return TRUE;
}

static struct TlsContext *
at_new_context_verify_ca(ULONG verify, STRPTR ca_path)
{
    struct TlsContext *ctx;
    struct TagItem tags[3];
    ULONG n;

    n = 0;
    tags[n].ti_Tag = ATSA_SSL_VERIFY;
    tags[n].ti_Data = (ULONG)verify;
    n++;
    if (ca_path != NULL && ca_path[0] != '\0') {
        tags[n].ti_Tag = ATSA_CA_BUNDLE_PATH;
        tags[n].ti_Data = (ULONG)ca_path;
        n++;
    }
    tags[n].ti_Tag = TAG_DONE;
    tags[n].ti_Data = 0;
    ctx = NewTlsContextA(tags);
    return ctx;
}

static LONG
at_attach_socket(struct TlsConnection *conn, LONG sock, STRPTR hostname,
    ULONG verify, BOOL nonblocking)
{
    struct TagItem tags[3];
    ULONG n;

    n = 0;
    tags[n].ti_Tag = ATTA_SSL_VERIFY;
    tags[n].ti_Data = (ULONG)verify;
    n++;
    if (nonblocking) {
        tags[n].ti_Tag = ATTA_NON_BLOCKING;
        tags[n].ti_Data = (ULONG)TRUE;
        n++;
    }
    tags[n].ti_Tag = TAG_DONE;
    tags[n].ti_Data = 0;
    return TlsAttachSocketA(conn, sock, hostname, tags);
}

static BOOL
at_file_exists(STRPTR path)
{
    BPTR lock;

    if (path == NULL || path[0] == '\0') {
        return FALSE;
    }
    lock = Lock((STRPTR)path, ACCESS_READ);
    if (lock == (BPTR)0) {
        return FALSE;
    }
    UnLock(lock);
    return TRUE;
}

static BOOL
at_install_test_ca(VOID)
{
    BPTR fh;
    LONG len;
    LONG total;
    LONG n;

    DeleteFile((STRPTR)ATLS_TEST_CA_RAM);
    len = (LONG)strlen(atlstest_ca_pem);
    fh = Open((STRPTR)ATLS_TEST_CA_RAM, MODE_NEWFILE);
    if (fh == (BPTR)0) {
        return FALSE;
    }
    total = 0;
    while (total < len) {
        n = Write(fh, (APTR)(atlstest_ca_pem + total), len - total);
        if (n <= 0) {
            Close(fh);
            DeleteFile((STRPTR)ATLS_TEST_CA_RAM);
            return FALSE;
        }
        total += n;
    }
    Close(fh);
    return TRUE;
}

static VOID
at_clear_base_ca_path(VOID)
{
    struct TagItem tags[2];

    tags[0].ti_Tag = ATBT_CA_BUNDLE_PATH;
    tags[0].ti_Data = (ULONG)"";
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    TlsBaseTagsA(tags);
    TlsClearTrustedCerts();
}

static STRPTR
at_test_ca_path(VOID)
{
    if (at_file_exists((STRPTR)ATLS_TEST_CA_RAM)) {
        return (STRPTR)ATLS_TEST_CA_RAM;
    }
    if (at_file_exists((STRPTR)ATLS_TEST_CA_REL)) {
        return (STRPTR)ATLS_TEST_CA_REL;
    }
    return NULL;
}

static VOID
at_test_error_strings(VOID)
{
    STRPTR s;

    at_step("TlsGetErrorString samples");
    s = TlsGetErrorString(0);
    at_dbg("TlsGetErrorString(0) -> \"%s\"", s ? (char *)s : "(null)");
    if (s != NULL && strcmp((char *)s, "No error") == 0) {
        at_note("TlsGetErrorString(0)", TRUE, NULL);
    } else {
        at_note("TlsGetErrorString(0)", FALSE, s);
    }

    s = TlsGetErrorString(ERROR_TLS_INVALID_HANDLE);
    at_dbg("TlsGetErrorString(%ld) -> \"%s\"",
        (long)ERROR_TLS_INVALID_HANDLE, s ? (char *)s : "(null)");
    if (s != NULL && strcmp((char *)s, "Invalid handle") == 0) {
        at_note("TlsGetErrorString(INVALID_HANDLE)", TRUE, NULL);
    } else {
        at_note("TlsGetErrorString(INVALID_HANDLE)", FALSE, s);
    }

    s = TlsGetErrorString(ERROR_TLS_WANT_READ);
    if (s != NULL && strstr((char *)s, "read") != NULL) {
        at_note("TlsGetErrorString(WANT_READ)", TRUE, NULL);
    } else {
        at_note("TlsGetErrorString(WANT_READ)", FALSE, s);
    }

    s = TlsGetErrorString(ERROR_TLS_WANT_WRITE);
    if (s != NULL && strstr((char *)s, "write") != NULL) {
        at_note("TlsGetErrorString(WANT_WRITE)", TRUE, NULL);
    } else {
        at_note("TlsGetErrorString(WANT_WRITE)", FALSE, s);
    }
}

static VOID
at_test_base_tags(VOID)
{
    struct TagItem tags[2];
    LONG rc;

    at_step("TlsBaseTagsA / TlsError");
    tags[0].ti_Tag = ATBT_SSL_VERIFY;
    tags[0].ti_Data = (ULONG)ATSSL_VERIFY_NONE;
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;

    at_log((STRPTR)"TlsBaseTagsA(tags) ATBT_SSL_VERIFY=ATSSL_VERIFY_NONE");
    rc = TlsBaseTagsA(tags);
    at_dbg("TlsBaseTagsA -> %ld", (long)rc);
    at_log_tls("after TlsBaseTagsA");
    if (rc != 0) {
        at_note_code("TlsBaseTagsA", rc);
        return;
    }
    if (TlsError() != 0) {
        at_note_code("TlsError after TlsBaseTagsA", TlsError());
        return;
    }
    at_note("TlsBaseTagsA", TRUE, (STRPTR)"ATSSL_VERIFY_NONE");
}

static VOID
at_test_task_attach(VOID)
{
    LONG rc;

    at_step("TlsTaskAttach / TlsTaskDetach");
    if (!at_ensure_test_socket()) {
        at_note_code("TlsTaskAttach", ERROR_TLS_IO);
        return;
    }
    at_errno_slot = 0;
    at_log((STRPTR)"TlsTaskAttach(SocketBase, &errno_slot)");
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    at_dbg("TlsTaskAttach -> %ld errno_slot=%ld", (long)rc, (long)at_errno_slot);
    at_log_tls("after TlsTaskAttach");
    if (rc != 0) {
        at_note_code("TlsTaskAttach", rc);
        return;
    }
    at_log((STRPTR)"TlsTaskDetach()");
    TlsTaskDetach();
    at_log_tls("after TlsTaskDetach");
    at_note("TlsTaskAttach/TlsTaskDetach", TRUE, (STRPTR)"caller SocketBase");
}

static VOID
at_test_context(VOID)
{
    struct TlsContext *ctx;
    struct TagItem tags[2];
    LONG rc;

    at_step("NewTlsContext / SetTlsContextAttrsA");
    ctx = NewTlsContextA(NULL);
    at_dbg("NewTlsContext -> %08lx", (unsigned long)ctx);
    if (ctx == NULL) {
        at_log_tls("NewTlsContext failed");
        at_note("NewTlsContext", FALSE, (STRPTR)"NULL");
        return;
    }

    tags[0].ti_Tag = ATSA_SSL_VERIFY;
    tags[0].ti_Data = (ULONG)ATSSL_VERIFY_NONE;
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    at_log((STRPTR)"SetTlsContextAttrsA(ATSA_SSL_VERIFY, ATSSL_VERIFY_NONE)");
    rc = SetTlsContextAttrsA(ctx, tags);
    at_dbg("SetTlsContextAttrsA -> %ld", (long)rc);
    at_log_tls("after SetTlsContextAttrsA");
    if (rc != 0) {
        DisposeTlsContext(ctx);
        at_note_code("SetTlsContextAttrsA", rc);
        return;
    }

    DisposeTlsContext(ctx);
    at_note("TlsContext lifecycle", TRUE, NULL);
}

static VOID
at_test_context_ca_path(VOID)
{
    struct TlsContext *ctx;
    struct TagItem tags[2];
    LONG rc;

    at_step("SetTlsContextAttrsA ATSA_CA_BUNDLE_PATH");
    ctx = NewTlsContextA(NULL);
    if (ctx == NULL) {
        at_note("NewTlsContext (CA path)", FALSE, (STRPTR)"NULL");
        return;
    }
    tags[0].ti_Tag = ATSA_CA_BUNDLE_PATH;
    tags[0].ti_Data = (ULONG)"RAM:TestCABundle.pem";
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    rc = SetTlsContextAttrsA(ctx, tags);
    if (rc != 0) {
        DisposeTlsContext(ctx);
        at_note_code("SetTlsContextAttrsA CA path", rc);
        return;
    }
    DisposeTlsContext(ctx);
    at_note("TlsContext ATSA_CA_BUNDLE_PATH", TRUE, NULL);
}

static VOID
at_test_attach_requires_task(VOID)
{
    struct TlsConnection *conn;
    LONG rc;

    /*
     * Run only while this task has never TlsTaskAttach'd (see at_run_offline
     * order).  Do not Detach-storm first: draining a resident library's task
     * list from a prior run corrupted the memlist and Alerted here.
     * Expect ERROR_TLS_IO from atls_bind_current_task before engine/AvailMem.
     */
    at_step("TlsAttachSocket without TlsTaskAttach");
    at_log((STRPTR)"NewTlsConnection (no prior TlsTaskAttach)");
    at_flush();
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        at_note("NewTlsConnection (no task)", FALSE, (STRPTR)"NULL");
        return;
    }
    at_log((STRPTR)"TlsAttachSocketA(sock=1) expect ERROR_TLS_IO");
    at_flush();
    rc = TlsAttachSocketA(conn, 1, (STRPTR)"localhost", NULL);
    at_dbg("TlsAttachSocket -> %ld TlsGetLastError=%ld",
        (long)rc, (long)TlsGetLastError(conn));
    if (rc == ERROR_TLS_IO) {
        at_note("TlsAttachSocket needs TlsTaskAttach", TRUE, (STRPTR)"IO expected");
    } else {
        at_note_code("TlsAttachSocket without task", rc);
    }
    DisposeTlsConnection(conn);
}

static VOID
at_test_dual_connections(VOID)
{
    struct TlsConnection *conn_a;
    struct TlsConnection *conn_b;
    UBYTE buf[8];
    LONG rc_a;
    LONG rc_b;

    at_step("Dual TlsConnection per-connection errors");
    if (!at_ensure_test_socket()) {
        return;
    }
    at_errno_slot = 0;
    rc_a = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    if (rc_a != 0) {
        at_note_code("TlsTaskAttach (dual)", rc_a);
        return;
    }

    conn_a = NewTlsConnection(NULL);
    conn_b = NewTlsConnection(NULL);
    if (conn_a == NULL || conn_b == NULL) {
        if (conn_a != NULL) {
            DisposeTlsConnection(conn_a);
        }
        if (conn_b != NULL) {
            DisposeTlsConnection(conn_b);
        }
        TlsTaskDetach();
        at_note("NewTlsConnection x2", FALSE, (STRPTR)"NULL");
        return;
    }

    rc_a = TlsRead(conn_a, buf, sizeof(buf), 1);
    rc_b = TlsRead(conn_b, buf, sizeof(buf), 1);
    at_dbg("TlsRead A -> %ld last=%ld  B -> %ld last=%ld",
        (long)rc_a, (long)TlsGetLastError(conn_a),
        (long)rc_b, (long)TlsGetLastError(conn_b));
    if (rc_a == ERROR_TLS_HANDSHAKE && rc_b == ERROR_TLS_HANDSHAKE
        && TlsGetLastError(conn_a) == ERROR_TLS_HANDSHAKE
        && TlsGetLastError(conn_b) == ERROR_TLS_HANDSHAKE) {
        at_note("Dual connection TlsGetLastError", TRUE, (STRPTR)"independent");
    } else {
        at_note("Dual connection TlsGetLastError", FALSE, (STRPTR)"mismatch");
    }

    DisposeTlsConnection(conn_a);
    DisposeTlsConnection(conn_b);
    TlsTaskDetach();
}

static VOID
at_test_task_refcount(VOID)
{
    LONG rc;

    at_step("TlsTaskAttach refcount");
    if (!at_ensure_test_socket()) {
        return;
    }
    at_errno_slot = 0;
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    if (rc != 0) {
        at_note_code("TlsTaskAttach (ref 1)", rc);
        return;
    }
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    if (rc != 0) {
        TlsTaskDetach();
        at_note_code("TlsTaskAttach (ref 2)", rc);
        return;
    }
    TlsTaskDetach();
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    if (rc != 0) {
        TlsTaskDetach();
        at_note_code("TlsTaskAttach after partial detach", rc);
        return;
    }
    TlsTaskDetach();
    TlsTaskDetach();
    at_note("TlsTaskAttach refcount", TRUE, (STRPTR)"nested attach/detach");
}

static VOID
at_test_connection_handles(VOID)
{
    struct TlsConnection *conn;
    UBYTE buf[16];
    LONG rc;

    at_step("TlsConnection handle validation");
    conn = NewTlsConnection(NULL);
    at_dbg("NewTlsConnection -> %08lx", (unsigned long)conn);
    if (conn == NULL) {
        at_log_tls("NewTlsConnection failed");
        at_note("NewTlsConnection", FALSE, (STRPTR)"NULL");
        return;
    }

    if (!at_ensure_test_socket()) {
        DisposeTlsConnection(conn);
        return;
    }
    at_errno_slot = 0;
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    if (rc != 0) {
        DisposeTlsConnection(conn);
        at_note_code("TlsTaskAttach (handles)", rc);
        return;
    }

    at_log((STRPTR)"TlsRead before attach (expect ERROR_TLS_HANDSHAKE)");
    rc = TlsRead(conn, buf, sizeof(buf), 5);
    at_dbg("TlsRead -> %ld TlsGetLastError=%ld", (long)rc, (long)TlsGetLastError(conn));
    if (rc != ERROR_TLS_HANDSHAKE) {
        at_note_code("TlsRead before attach", rc);
    } else {
        at_note("TlsRead before attach", TRUE, (STRPTR)"HANDSHAKE expected");
    }

    at_log((STRPTR)"TlsAttachSocketA(sock=-1) (expect ERROR_TLS_INVALID_HANDLE)");
    rc = TlsAttachSocketA(conn, -1, (STRPTR)"localhost", NULL);
    at_dbg("TlsAttachSocket -> %ld", (long)rc);
    if (rc != ERROR_TLS_INVALID_HANDLE) {
        at_note_code("TlsAttachSocket bad sock", rc);
    } else {
        at_note("TlsAttachSocket bad sock", TRUE, NULL);
    }

    DisposeTlsConnection(conn);
    TlsTaskDetach();
    at_note("DisposeTlsConnection (no attach)", TRUE, NULL);
}

static VOID
at_test_trust_store_stubs(VOID)
{
    LONG rc;

    at_step("Trust store stubs (Tier 3)");
    at_log((STRPTR)"TlsLoadCABundle(RAM:CABundle.pem)");
    rc = TlsLoadCABundle((STRPTR)"RAM:CABundle.pem");
    at_dbg("TlsLoadCABundle -> %ld", (long)rc);
    at_log_tls("after TlsLoadCABundle");
    if (rc != 0) {
        at_note_code("TlsLoadCABundle", rc);
    } else {
        at_note("TlsLoadCABundle", TRUE, (STRPTR)"path stored");
    }

    at_log((STRPTR)"TlsAddTrustedCert(dummy, 5, ATCF_PEM)");
    rc = TlsAddTrustedCert((APTR)"dummy", 5, ATCF_PEM);
    at_dbg("TlsAddTrustedCert -> %ld", (long)rc);
    if (rc != ERROR_TLS_NOT_IMPLEMENTED) {
        at_note_code("TlsAddTrustedCert", rc);
    } else {
        at_note("TlsAddTrustedCert", TRUE, (STRPTR)"NOT_IMPLEMENTED");
    }

    TlsClearTrustedCerts();
    at_note("TlsClearTrustedCerts", TRUE, NULL);
}

static VOID
at_test_tls_ok_semantics(VOID)
{
    at_step("at_tls_ok / at_tls_want semantics");
    if (!at_tls_ok(ERROR_TLS_WANT_READ) && !at_tls_ok(ERROR_TLS_WANT_WRITE)
        && !at_tls_ok(ERROR_TLS_VERIFY) && at_tls_ok(128)) {
        at_note("at_tls_ok rejects errors", TRUE, NULL);
    } else {
        at_note("at_tls_ok rejects errors", FALSE, NULL);
    }
    if (at_tls_want(ERROR_TLS_WANT_READ) && at_tls_want(ERROR_TLS_WANT_WRITE)
        && !at_tls_want(ERROR_TLS_HANDSHAKE)) {
        at_note("at_tls_want WANT codes", TRUE, NULL);
    } else {
        at_note("at_tls_want WANT codes", FALSE, NULL);
    }
}

static VOID
at_test_verify_peer_no_ca(VOID)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    LONG rc;

    at_step("VERIFY_PEER without CA anchors");
    at_clear_base_ca_path();
    if (!at_ensure_task_attached()) {
        return;
    }
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER, NULL);
    if (ctx == NULL) {
        TlsTaskDetach();
        at_note("NewTlsContext (verify no ca)", FALSE, (STRPTR)"NULL");
        return;
    }
    conn = NewTlsConnection(ctx);
    if (conn == NULL) {
        DisposeTlsContext(ctx);
        TlsTaskDetach();
        at_note("NewTlsConnection (verify no ca)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_PEER, FALSE);
    at_dbg("TlsAttachSocket VERIFY_PEER no CA -> %ld last=%ld",
        (long)rc, (long)TlsGetLastError(conn));
    if (rc == ERROR_TLS_VERIFY && TlsGetLastError(conn) == ERROR_TLS_VERIFY) {
        at_note("VERIFY_PEER no CA", TRUE, (STRPTR)"VERIFY at attach");
    } else {
        at_note_code("VERIFY_PEER no CA", rc);
    }
    DisposeTlsConnection(conn);
    DisposeTlsContext(ctx);
    TlsTaskDetach();
}

static VOID
at_test_verify_peer_missing_ca(VOID)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    LONG rc;

    at_step("VERIFY_PEER missing CA bundle file");
    if (!at_ensure_task_attached()) {
        return;
    }
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER,
        (STRPTR)ATLS_TEST_CA_MISSING);
    if (ctx == NULL) {
        TlsTaskDetach();
        at_note("NewTlsContext (missing CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    conn = NewTlsConnection(ctx);
    if (conn == NULL) {
        DisposeTlsContext(ctx);
        TlsTaskDetach();
        at_note("NewTlsConnection (missing CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_PEER, FALSE);
    at_dbg("TlsAttachSocket missing bundle -> %ld last=%ld",
        (long)rc, (long)TlsGetLastError(conn));
    if (rc == ERROR_TLS_IO && TlsGetLastError(conn) == ERROR_TLS_IO) {
        at_note("VERIFY_PEER missing CA file", TRUE, (STRPTR)"IO at attach");
    } else {
        at_note_code("VERIFY_PEER missing CA file", rc);
    }
    DisposeTlsConnection(conn);
    DisposeTlsContext(ctx);
    TlsTaskDetach();
}

static VOID
at_test_trust_pem_bundle_attach(VOID)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    STRPTR ca_path;
    LONG rc;

    at_step("PEM CA bundle load + VERIFY_PEER attach");
    ca_path = at_test_ca_path();
    if (ca_path == NULL) {
        at_note("PEM CA bundle attach", FALSE,
            (STRPTR)"no test CA (RAM: or testdata/)");
        return;
    }
    if (!at_ensure_task_attached()) {
        return;
    }
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER, ca_path);
    if (ctx == NULL) {
        TlsTaskDetach();
        at_note("NewTlsContext (PEM CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    conn = NewTlsConnection(ctx);
    if (conn == NULL) {
        DisposeTlsContext(ctx);
        TlsTaskDetach();
        at_note("NewTlsConnection (PEM CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_PEER, FALSE);
    at_dbg("TlsAttachSocket with PEM anchors -> %ld", (long)rc);
    if (rc == 0) {
        at_note("PEM CA bundle attach", TRUE, (STRPTR)"engine OK");
    } else {
        at_note_code("PEM CA bundle attach", rc);
    }
    DisposeTlsConnection(conn);
    DisposeTlsContext(ctx);
    TlsTaskDetach();
}

static VOID
at_test_cacert_bundle_load(VOID)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    LONG rc;

    at_step("Mozilla cacert.pem bundle load + VERIFY_PEER attach");
    if (!at_file_exists((STRPTR)ATLS_TEST_CACERT_REL)) {
        at_log((STRPTR)"(skip cacert.pem; copy testdata/cacert.pem to Examples)");
        return;
    }
    if (!at_ensure_task_attached()) {
        return;
    }
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER, (STRPTR)ATLS_TEST_CACERT_REL);
    if (ctx == NULL) {
        TlsTaskDetach();
        at_note("NewTlsContext (cacert)", FALSE, (STRPTR)"NULL");
        return;
    }
    conn = NewTlsConnection(ctx);
    if (conn == NULL) {
        DisposeTlsContext(ctx);
        TlsTaskDetach();
        at_note("NewTlsConnection (cacert)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_PEER, FALSE);
    at_dbg("TlsAttachSocket cacert bundle -> %ld", (long)rc);
    if (rc == 0) {
        at_note("cacert.pem bundle attach", TRUE, (STRPTR)"engine OK");
    } else {
        at_note_code("cacert.pem bundle attach", rc);
    }
    DisposeTlsConnection(conn);
    DisposeTlsContext(ctx);
    TlsTaskDetach();
}

static VOID
at_test_atbt_ca_bundle_attach(VOID)
{
    struct TlsConnection *conn;
    struct TagItem tags[2];
    STRPTR ca_path;
    LONG rc;

    at_step("ATBT_CA_BUNDLE_PATH default + VERIFY_PEER attach");
    ca_path = at_test_ca_path();
    if (ca_path == NULL) {
        at_note("ATBT_CA_BUNDLE_PATH attach", FALSE,
            (STRPTR)"no test CA (RAM: or testdata/)");
        return;
    }
    tags[0].ti_Tag = ATBT_CA_BUNDLE_PATH;
    tags[0].ti_Data = (ULONG)ca_path;
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    rc = TlsBaseTagsA(tags);
    if (rc != 0) {
        at_note_code("TlsBaseTagsA CA path", rc);
        return;
    }
    if (!at_ensure_task_attached()) {
        return;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        TlsTaskDetach();
        at_note("NewTlsConnection (ATBT CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_PEER, FALSE);
    at_dbg("TlsAttachSocket ATBT CA -> %ld", (long)rc);
    if (rc == 0) {
        at_note("ATBT_CA_BUNDLE_PATH attach", TRUE, (STRPTR)"inherited path");
    } else {
        at_note_code("ATBT_CA_BUNDLE_PATH attach", rc);
    }
    DisposeTlsConnection(conn);
    TlsTaskDetach();
}

static VOID
at_test_deferred_handshake_offline(VOID)
{
    struct TlsConnection *conn;
    UBYTE buf[4];
    LONG rc_read;
    LONG rc_write;

    at_step("Deferred handshake (read before write, offline)");
    if (!at_ensure_task_attached()) {
        return;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        TlsTaskDetach();
        at_note("NewTlsConnection (deferred)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc_read = 0;
    rc_write = 0;
    if (at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_NONE, FALSE) != 0) {
        DisposeTlsConnection(conn);
        TlsTaskDetach();
        at_note("Deferred handshake attach", FALSE, NULL);
        return;
    }
    rc_read = TlsRead(conn, buf, sizeof(buf), 1);
    at_dbg("TlsRead before handshake -> %ld last=%ld",
        (long)rc_read, (long)TlsGetLastError(conn));
    if (rc_read != ERROR_TLS_HANDSHAKE) {
        DisposeTlsConnection(conn);
        TlsTaskDetach();
        at_note_code("TlsRead before handshake", rc_read);
        return;
    }
    rc_write = TlsWrite(conn, (APTR)"x", 1);
    at_dbg("TlsWrite drives handshake -> %ld last=%ld",
        (long)rc_write, (long)TlsGetLastError(conn));
  /* I/O may fail on dummy sock=1; HANDSHAKE or socket error is acceptable. */
    if (rc_write == ERROR_TLS_HANDSHAKE || rc_write == ERROR_TLS_IO
        || rc_write == ERROR_TLS_WRITE_FAILED || at_tls_ok(rc_write)
        || at_tls_want(rc_write)) {
        at_note("Deferred handshake offline", TRUE, (STRPTR)"read blocked");
    } else {
        at_note_code("Deferred handshake offline write", rc_write);
    }
    DisposeTlsConnection(conn);
    TlsTaskDetach();
}

static VOID
at_test_conn_vs_bootstrap_error(VOID)
{
    struct TlsConnection *conn;
    struct TagItem tags[2];
    UBYTE buf[4];
    LONG rc;
    LONG boot_err;
    LONG conn_err;

    at_step("TlsGetLastError vs TlsError()");
    tags[0].ti_Tag = ATBT_SSL_VERIFY;
    tags[0].ti_Data = (ULONG)ATSSL_VERIFY_NONE;
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    rc = TlsBaseTagsA(tags);
    if (rc != 0) {
        at_note_code("TlsBaseTagsA (error split)", rc);
        return;
    }
    if (!at_ensure_task_attached()) {
        return;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        TlsTaskDetach();
        at_note("NewTlsConnection (error split)", FALSE, (STRPTR)"NULL");
        return;
    }
    boot_err = TlsError();
    rc = TlsRead(conn, buf, sizeof(buf), 1);
    conn_err = TlsGetLastError(conn);
    at_dbg("TlsRead -> %ld boot=%ld conn=%ld", (long)rc, (long)boot_err,
        (long)conn_err);
    if (rc == ERROR_TLS_HANDSHAKE && conn_err == ERROR_TLS_HANDSHAKE) {
        at_note("TlsGetLastError per conn", TRUE, (STRPTR)"HANDSHAKE");
    } else {
        at_note("TlsGetLastError per conn", FALSE, NULL);
    }
    DisposeTlsConnection(conn);
    TlsTaskDetach();
}

static VOID
at_test_nonblocking_attach_tag(VOID)
{
    struct TlsConnection *conn;
    LONG rc;

    at_step("ATTA_NON_BLOCKING attach tag");
    if (!at_ensure_task_attached()) {
        return;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        TlsTaskDetach();
        at_note("NewTlsConnection (nonblock)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_NONE, TRUE);
    at_dbg("TlsAttachSocket NON_BLOCKING -> %ld", (long)rc);
    if (rc == 0) {
        at_note("ATTA_NON_BLOCKING attach", TRUE, NULL);
    } else {
        at_note_code("ATTA_NON_BLOCKING attach", rc);
    }
    DisposeTlsConnection(conn);
    TlsTaskDetach();
}

static VOID
at_test_get_peer_cert_no_handshake(VOID)
{
    struct TlsConnection *conn;
    struct TlsPeerCert cert;
    LONG rc;

    at_step("TlsGetPeerCert before handshake");
    if (!at_ensure_task_attached()) {
        return;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        TlsTaskDetach();
        at_note("NewTlsConnection (peer cert)", FALSE, (STRPTR)"NULL");
        return;
    }
    memset(&cert, 0, sizeof(cert));
    rc = TlsGetPeerCert(conn, &cert);
    at_dbg("TlsGetPeerCert pre-handshake -> %ld", (long)rc);
    if (rc == ERROR_TLS_PROTOCOL) {
        at_note("TlsGetPeerCert pre-handshake", TRUE, (STRPTR)"PROTOCOL");
    } else {
        at_note_code("TlsGetPeerCert pre-handshake", rc);
    }
    TlsPeerCertFree(&cert);
    DisposeTlsConnection(conn);
    TlsTaskDetach();
}

/*
 * Accept bare hostnames or URLs (https://host/path).  gethostbyname() needs
 * the host part only.
 */
static STRPTR
at_normalize_host(STRPTR in, char *buf, ULONG buflen)
{
    STRPTR host;
    STRPTR p;
    ULONG i;

    host = in;
    if (host == NULL) {
        buf[0] = '\0';
        return (STRPTR)buf;
    }
    if (strncmp((char *)host, "https://", 8) == 0) {
        host += 8;
    } else if (strncmp((char *)host, "http://", 7) == 0) {
        host += 7;
    }
    i = 0;
    p = host;
    while (*p != '\0' && *p != '/' && *p != ':' && i < (buflen - 1)) {
        buf[i++] = *p++;
    }
    buf[i] = '\0';
    return (STRPTR)buf;
}

static BOOL
at_tcp_connect(STRPTR host, ULONG port, LONG *out_sock)
{
    struct hostent *he;
    struct sockaddr_in sa;
    LONG sock;
    LONG fd;
    char addrbuf[32];

    at_log((STRPTR)"gethostbyname()");
    he = gethostbyname((char *)host);
    if (he == NULL || he->h_addr_list == NULL || he->h_addr_list[0] == NULL) {
        at_dbg("gethostbyname failed errno=%ld h_errno=%ld",
            (long)errno, (long)h_errno);
        return FALSE;
    }
    sprintf(addrbuf, "%lu.%lu.%lu.%lu",
        (unsigned long)((UBYTE)he->h_addr_list[0][0]),
        (unsigned long)((UBYTE)he->h_addr_list[0][1]),
        (unsigned long)((UBYTE)he->h_addr_list[0][2]),
        (unsigned long)((UBYTE)he->h_addr_list[0][3]));
    at_dbg("resolved %s -> %s port %lu", (char *)host, addrbuf,
        (unsigned long)port);

    sock = socket(AF_INET, SOCK_STREAM, 0);
    at_dbg("socket() -> %ld", (long)sock);
    if (sock < 0) {
        return FALSE;
    }
    if (sock == 0) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            CloseSocket(sock);
            sock = fd;
        }
    }

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((UWORD)port);
    memcpy(&sa.sin_addr, he->h_addr_list[0], (size_t)he->h_length);

    if (connect(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        at_dbg("connect failed errno=%ld", (long)errno);
        CloseSocket(sock);
        return FALSE;
    }
    at_dbg("connect OK sock=%ld", (long)sock);

    *out_sock = sock;
    return TRUE;
}

static LONG
at_https_tls_write_get(struct TlsConnection *conn, STRPTR host)
{
    char req[256];
    LONG rc;

    sprintf(req, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", (char *)host);
    at_dbg("request %lu bytes", (unsigned long)strlen(req));
    rc = TlsWrite(conn, (APTR)req, (ULONG)strlen(req));
    at_dbg("TlsWrite -> %ld last=%ld", (long)rc, (long)TlsGetLastError(conn));
    return rc;
}

static BOOL
at_https_exchange(STRPTR host_arg, ULONG verify, STRPTR ca_path, STRPTR label,
    BOOL probe_deferred, BOOL probe_peer_cert)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    char hostbuf[256];
    STRPTR host;
    LONG sock;
    LONG rc;
    LONG n;
    ULONG got;
    STRPTR p;

    at_step(label);
    host = at_normalize_host(host_arg, hostbuf, (ULONG)sizeof(hostbuf));
    at_dbg("host_arg=\"%s\" normalized=\"%s\" verify=%lu ca=%s",
        host_arg ? (char *)host_arg : "", (char *)host,
        (unsigned long)verify, ca_path ? (char *)ca_path : "(none)");
    if (host[0] == '\0') {
        at_note(label, FALSE, (STRPTR)"no host");
        return FALSE;
    }
    if (verify != ATSSL_VERIFY_NONE && (ca_path == NULL || ca_path[0] == '\0')) {
        at_note(label, FALSE, (STRPTR)"VERIFY_PEER needs -ca path");
        return FALSE;
    }
    if (verify != ATSSL_VERIFY_NONE && !at_file_exists(ca_path)) {
        at_note(label, FALSE, ca_path);
        return FALSE;
    }

    if (!at_ensure_test_socket()) {
        return FALSE;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock)) {
        at_note("TCP connect", FALSE, host);
        return FALSE;
    }
    at_note("TCP connect", TRUE, host);

    if (!at_ensure_task_attached()) {
        CloseSocket(sock);
        return FALSE;
    }

    ctx = NULL;
    if (ca_path != NULL && ca_path[0] != '\0') {
        ctx = at_new_context_verify_ca(verify, ca_path);
        if (ctx == NULL) {
            CloseSocket(sock);
            TlsTaskDetach();
            at_note("NewTlsContext (live)", FALSE, (STRPTR)"NULL");
            return FALSE;
        }
        conn = NewTlsConnection(ctx);
    } else {
        conn = NewTlsConnection(NULL);
    }
    at_dbg("NewTlsConnection -> %08lx sock=%ld",
        (unsigned long)conn, (long)sock);
    if (conn == NULL) {
        if (ctx != NULL) {
            DisposeTlsContext(ctx);
        }
        CloseSocket(sock);
        TlsTaskDetach();
        at_note("NewTlsConnection (live)", FALSE, (STRPTR)"NULL");
        return FALSE;
    }

    rc = at_attach_socket(conn, sock, host, verify, FALSE);
    at_dbg("TlsAttachSocket -> %ld TlsGetLastError=%ld",
        (long)rc, (long)TlsGetLastError(conn));
    if (rc != 0) {
        CloseSocket(sock);
        DisposeTlsConnection(conn);
        if (ctx != NULL) {
            DisposeTlsContext(ctx);
        }
        TlsTaskDetach();
        at_note_code("TlsAttachSocket (live)", rc);
        return FALSE;
    }
    at_note("TlsAttachSocket (live)", TRUE, NULL);

    if (probe_deferred) {
        UBYTE prebuf[4];

        rc = TlsRead(conn, prebuf, sizeof(prebuf), 2);
        at_dbg("TlsRead before write (deferred) -> %ld last=%ld",
            (long)rc, (long)TlsGetLastError(conn));
        if (rc == ERROR_TLS_HANDSHAKE) {
            at_note("Deferred handshake (live)", TRUE, (STRPTR)"read blocked");
        } else {
            at_note("Deferred handshake (live)", FALSE, (STRPTR)"unexpected rc");
        }
    }

    rc = at_https_tls_write_get(conn, host);
    if (!at_tls_ok(rc)) {
        TlsShutdown(conn);
        CloseSocket(sock);
        if (rc == ERROR_TLS_VERIFY) {
            at_note_verify_fail(conn, (STRPTR)"TlsWrite GET", rc);
        } else {
            at_note_code("TlsWrite GET", rc);
        }
        DisposeTlsConnection(conn);
        if (ctx != NULL) {
            DisposeTlsContext(ctx);
        }
        TlsTaskDetach();
        return FALSE;
    }

    got = 0;
    at_live_body[0] = '\0';
    for (n = 0; n < 8; n++) {
        at_dbg("TlsRead attempt %ld pending=%lu",
            (long)(n + 1), (unsigned long)TlsPending(conn));
        rc = TlsRead(conn, at_live_body + got,
            (ULONG)(sizeof(at_live_body) - got - 1), 30);
        at_dbg("TlsRead -> %ld (total got %lu)", (long)rc, (unsigned long)got);
        if (at_tls_ok(rc)) {
            got += (ULONG)rc;
            at_live_body[got] = '\0';
            if (got >= 12) {
                break;
            }
        } else if (rc == 0) {
            break;
        } else if (at_tls_want(rc)) {
            continue;
        } else {
            TlsShutdown(conn);
            CloseSocket(sock);
            DisposeTlsConnection(conn);
            if (ctx != NULL) {
                DisposeTlsContext(ctx);
            }
            TlsTaskDetach();
            at_note_code("TlsRead response", rc);
            return FALSE;
        }
    }

    if (probe_peer_cert) {
        struct TlsPeerCert cert;
        struct TlsPeerCertInfo info;
        struct TlsSessionInfo sess;
        ULONG chain_n;
        ULONG ci;

        memset(&cert, 0, sizeof(cert));
        rc = TlsGetPeerCert(conn, &cert);
        at_dbg("TlsGetPeerCert after handshake -> %ld", (long)rc);
        if (rc == 0) {
            at_note("TlsGetPeerCert (live)", TRUE,
                cert.tpc_CommonName ? cert.tpc_CommonName : (STRPTR)"(no CN)");
        } else {
            at_note_code("TlsGetPeerCert (live)", rc);
        }
        TlsPeerCertFree(&cert);

        memset(&info, 0, sizeof(info));
        rc = TlsGetPeerCertInfo(conn, &info);
        at_dbg("TlsGetPeerCertInfo -> %ld der=%lu bits=%lu",
            (long)rc, (unsigned long)info.tpi_DerLen,
            (unsigned long)info.tpi_PublicKeyBits);
        if (rc == 0) {
            at_note("TlsGetPeerCertInfo (live)", TRUE,
                info.tpi_FingerprintSHA256 ?
                    info.tpi_FingerprintSHA256 : (STRPTR)"(no fp)");
        } else {
            at_note_code("TlsGetPeerCertInfo (live)", rc);
        }
        TlsPeerCertInfoFree(&info);

        chain_n = TlsGetPeerCertChainCount(conn);
        at_dbg("TlsGetPeerCertChainCount -> %lu", (unsigned long)chain_n);
        for (ci = 0; ci < chain_n && ci < 8; ci++) {
            memset(&info, 0, sizeof(info));
            rc = TlsGetPeerCertChain(conn, ci, &info);
            if (rc == 0) {
                at_dbg("  chain[%lu] CN=%s", (unsigned long)ci,
                    info.tpi_CommonName ? (char *)info.tpi_CommonName : "?");
            }
            TlsPeerCertInfoFree(&info);
        }

        memset(&sess, 0, sizeof(sess));
        rc = TlsGetSessionInfo(conn, &sess);
        at_dbg("TlsGetSessionInfo -> %ld proto=%s suite=%s",
            (long)rc,
            sess.tsi_Protocol ? (char *)sess.tsi_Protocol : "?",
            sess.tsi_CipherSuite ? (char *)sess.tsi_CipherSuite : "?");
        if (rc == 0) {
            at_note("TlsGetSessionInfo (live)", TRUE,
                sess.tsi_Protocol ? sess.tsi_Protocol : (STRPTR)"ok");
        } else {
            at_note_code("TlsGetSessionInfo (live)", rc);
        }
        TlsSessionInfoFree(&sess);
    }

    TlsShutdown(conn);
    CloseSocket(sock);
    DisposeTlsConnection(conn);
    if (ctx != NULL) {
        DisposeTlsContext(ctx);
    }
    TlsTaskDetach();

    p = (STRPTR)at_live_body;
    at_dbg("response %lu bytes", (unsigned long)got);
    if (at_verbose && got > 0) {
        ULONG show;
        char snippet[128];
        ULONG si;

        show = got;
        if (show > 80) {
            show = 80;
        }
        si = 0;
        while (si < show && p[si] != '\0') {
            if (p[si] == '\r' || p[si] == '\n') {
                snippet[si] = ' ';
            } else {
                snippet[si] = (char)p[si];
            }
            si++;
        }
        snippet[si] = '\0';
        at_dbg("body head: \"%s\"", snippet);
    }
    if (got >= 4 && p[0] == 'H' && p[1] == 'T' && p[2] == 'T' && p[3] == 'P') {
        at_note(label, TRUE, (STRPTR)"HTTP prefix");
        return TRUE;
    }
    at_note(label, FALSE, (STRPTR)"no HTTP prefix");
    return FALSE;
}

static VOID
at_test_https_wrong_ca(STRPTR host_arg)
{
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    char hostbuf[256];
    STRPTR host;
    STRPTR ca_path;
    char req[256];
    LONG sock;
    LONG rc;

    at_step("HTTPS wrong CA verify failure (live)");
    ca_path = at_test_ca_path();
    if (ca_path == NULL) {
        at_note("HTTPS wrong CA", FALSE, (STRPTR)"no test CA file");
        return;
    }
    host = at_normalize_host(host_arg, hostbuf, (ULONG)sizeof(hostbuf));
    if (host[0] == '\0') {
        return;
    }
    if (!at_ensure_test_socket()) {
        return;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock)) {
        at_note("TCP connect (wrong CA)", FALSE, host);
        return;
    }
    if (!at_ensure_task_attached()) {
        CloseSocket(sock);
        return;
    }
    ctx = at_new_context_verify_ca(ATSSL_VERIFY_PEER, ca_path);
    if (ctx == NULL) {
        CloseSocket(sock);
        TlsTaskDetach();
        at_note("NewTlsContext (wrong CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    conn = NewTlsConnection(ctx);
    if (conn == NULL) {
        DisposeTlsContext(ctx);
        CloseSocket(sock);
        TlsTaskDetach();
        at_note("NewTlsConnection (wrong CA)", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn, sock, host, ATSSL_VERIFY_PEER, FALSE);
    if (rc != 0) {
        CloseSocket(sock);
        DisposeTlsConnection(conn);
        DisposeTlsContext(ctx);
        TlsTaskDetach();
        at_note_code("TlsAttachSocket (wrong CA)", rc);
        return;
    }
    sprintf(req, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", (char *)host);
    rc = TlsWrite(conn, (APTR)req, (ULONG)strlen(req));
    at_dbg("TlsWrite wrong CA -> %ld last=%ld",
        (long)rc, (long)TlsGetLastError(conn));
    if (!at_tls_ok(rc) && (TlsGetLastError(conn) == ERROR_TLS_VERIFY
        || TlsGetLastError(conn) == ERROR_TLS_HANDSHAKE
        || rc == ERROR_TLS_VERIFY || rc == ERROR_TLS_HANDSHAKE)) {
        at_note("HTTPS wrong CA verify", TRUE, (STRPTR)"expected failure");
    } else {
        at_note("HTTPS wrong CA verify", FALSE, (STRPTR)"handshake succeeded?");
    }
    TlsShutdown(conn);
    CloseSocket(sock);
    DisposeTlsConnection(conn);
    DisposeTlsContext(ctx);
    TlsTaskDetach();
}

static VOID
at_test_https_dual(STRPTR host_arg)
{
    struct TlsConnection *conn_a;
    struct TlsConnection *conn_b;
    char hostbuf[256];
    STRPTR host;
    char req[256];
    UBYTE body_a[512];
    UBYTE body_b[512];
    LONG sock_a;
    LONG sock_b;
    LONG rc;
    ULONG got_a;
    ULONG got_b;

    at_step("Dual live HTTPS connections");
    host = at_normalize_host(host_arg, hostbuf, (ULONG)sizeof(hostbuf));
    if (host[0] == '\0') {
        return;
    }
    if (!at_ensure_test_socket()) {
        return;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock_a)) {
        at_note("Dual TCP connect A", FALSE, host);
        return;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock_b)) {
        CloseSocket(sock_a);
        at_note("Dual TCP connect B", FALSE, host);
        return;
    }
    if (!at_ensure_task_attached()) {
        CloseSocket(sock_a);
        CloseSocket(sock_b);
        return;
    }
    conn_a = NewTlsConnection(NULL);
    conn_b = NewTlsConnection(NULL);
    if (conn_a == NULL || conn_b == NULL) {
        if (conn_a != NULL) {
            DisposeTlsConnection(conn_a);
        }
        if (conn_b != NULL) {
            DisposeTlsConnection(conn_b);
        }
        CloseSocket(sock_a);
        CloseSocket(sock_b);
        TlsTaskDetach();
        at_note("Dual NewTlsConnection", FALSE, (STRPTR)"NULL");
        return;
    }
    rc = at_attach_socket(conn_a, sock_a, host, ATSSL_VERIFY_NONE, FALSE);
    if (rc != 0 || at_attach_socket(conn_b, sock_b, host, ATSSL_VERIFY_NONE, FALSE) != 0) {
        CloseSocket(sock_a);
        CloseSocket(sock_b);
        DisposeTlsConnection(conn_a);
        DisposeTlsConnection(conn_b);
        TlsTaskDetach();
        at_note("Dual TlsAttachSocket", FALSE, NULL);
        return;
    }
    sprintf(req, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", (char *)host);
    rc = TlsWrite(conn_a, (APTR)req, (ULONG)strlen(req));
    if (!at_tls_ok(rc)) {
        TlsShutdown(conn_a);
        TlsShutdown(conn_b);
        CloseSocket(sock_a);
        CloseSocket(sock_b);
        DisposeTlsConnection(conn_a);
        DisposeTlsConnection(conn_b);
        TlsTaskDetach();
        at_note_code("Dual TlsWrite A", rc);
        return;
    }
    rc = TlsWrite(conn_b, (APTR)req, (ULONG)strlen(req));
    if (!at_tls_ok(rc)) {
        TlsShutdown(conn_a);
        TlsShutdown(conn_b);
        CloseSocket(sock_a);
        CloseSocket(sock_b);
        DisposeTlsConnection(conn_a);
        DisposeTlsConnection(conn_b);
        TlsTaskDetach();
        at_note_code("Dual TlsWrite B", rc);
        return;
    }
    got_a = 0;
    got_b = 0;
    body_a[0] = '\0';
    body_b[0] = '\0';
    rc = TlsRead(conn_a, body_a, sizeof(body_a) - 1, 30);
    if (at_tls_ok(rc)) {
        got_a = (ULONG)rc;
        body_a[got_a] = '\0';
    }
    rc = TlsRead(conn_b, body_b, sizeof(body_b) - 1, 30);
    if (at_tls_ok(rc)) {
        got_b = (ULONG)rc;
        body_b[got_b] = '\0';
    }
    at_dbg("dual got A=%lu B=%lu last A=%ld B=%ld",
        (unsigned long)got_a, (unsigned long)got_b,
        (long)TlsGetLastError(conn_a), (long)TlsGetLastError(conn_b));
    TlsShutdown(conn_a);
    TlsShutdown(conn_b);
    CloseSocket(sock_a);
    CloseSocket(sock_b);
    DisposeTlsConnection(conn_a);
    DisposeTlsConnection(conn_b);
    TlsTaskDetach();
    if (got_a >= 4 && got_b >= 4
        && body_a[0] == 'H' && body_b[0] == 'H') {
        at_note("Dual live HTTPS", TRUE, (STRPTR)"both HTTP");
    } else {
        at_note("Dual live HTTPS", FALSE, NULL);
    }
}

/*
 * Nami / amihttp page-load shape against amitls (ht_ssl_amitls.c):
 *   TlsTaskAttach once per task (amihttp also re-attaches before each
 *   TlsWrite/TlsRead), NewTlsConnection per hop, VERIFY_NONE at attach,
 *   deferred handshake on first TlsWrite, drain body like nami_txn_read_body
 *   (realloc growth), DisposeTlsConnection, AvailMem between hops.
 * Keepalive phase: HTTP/1.1 Connection: keep-alive multi-GET on one TLS fd.
 */
#define AT_BROWSER_PATHS       5
#define AT_BROWSER_BODY_CAP    (512UL * 1024UL)
#define AT_BROWSER_READ_CHUNK  4096UL

static BOOL
at_memlist_probe(STRPTR where)
{
    ULONG free_mem;
    ULONG largest;
    char buf[96];

    free_mem = AvailMem(MEMF_ANY);
    largest = AvailMem(MEMF_ANY | MEMF_LARGEST);
    at_dbg("AvailMem %s free=%lu largest=%lu",
        where != NULL ? (char *)where : "",
        (unsigned long)free_mem, (unsigned long)largest);
    if (free_mem == 0UL || largest == 0UL || largest > free_mem) {
        sprintf(buf, "%s free=%lu largest=%lu",
            where != NULL ? (char *)where : "?",
            (unsigned long)free_mem, (unsigned long)largest);
        at_note("AvailMem (browser)", FALSE, (STRPTR)buf);
        return FALSE;
    }
    return TRUE;
}

static LONG
at_browser_reattach(VOID)
{
    LONG rc;

    /*
     * amihttp ht_ssl_send/recv calls TlsTaskAttach before every LVO.  Nested
     * attach bumps the task refcount; leave the outer attach for detach.
     */
    at_errno_slot = 0;
    rc = TlsTaskAttach(SocketBase, (APTR)&at_errno_slot);
    return rc;
}

static LONG
at_browser_write_get(struct TlsConnection *conn, STRPTR host, STRPTR path,
    BOOL keepalive)
{
    char req[384];
    LONG rc;
    LONG wr;

    if (path == NULL || path[0] == '\0') {
        path = (STRPTR)"/";
    }
    if (keepalive) {
        sprintf(req,
            "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n"
            "User-Agent: ATlsTest/1.2 (Nami-sim)\r\n\r\n",
            (char *)path, (char *)host);
    } else {
        sprintf(req,
            "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n"
            "User-Agent: ATlsTest/1.2 (Nami-sim)\r\n\r\n",
            (char *)path, (char *)host);
    }
    /*
     * amihttp ht_ssl_send attaches before TlsWrite.  Balance with Detach so
     * the outer session attach keeps refcount 1.
     */
    rc = at_browser_reattach();
    if (rc != 0) {
        return rc;
    }
    at_dbg("browser GET %s (%s) %lu bytes",
        (char *)path, keepalive ? "keepalive" : "close",
        (unsigned long)strlen(req));
    wr = TlsWrite(conn, (APTR)req, (ULONG)strlen(req));
    TlsTaskDetach();
    at_dbg("TlsWrite -> %ld last=%ld", (long)wr, (long)TlsGetLastError(conn));
    return wr;
}

static BOOL
at_browser_response_complete(UBYTE *buf, ULONG used, BOOL one_response)
{
    UBYTE *hdr_end;
    UBYTE *p;
    ULONG hdr_len;
    ULONG cl;
    ULONG want;

    if (buf == NULL || used < 4UL) {
        return FALSE;
    }
    if (!one_response) {
        return FALSE;
    }
    hdr_end = (UBYTE *)strstr((char *)buf, "\r\n\r\n");
    if (hdr_end == NULL) {
        return FALSE;
    }
    hdr_len = (ULONG)(hdr_end - buf) + 4UL;
    cl = 0UL;
    p = (UBYTE *)strstr((char *)buf, "Content-Length:");
    if (p == NULL) {
        p = (UBYTE *)strstr((char *)buf, "content-length:");
    }
    if (p != NULL && (ULONG)(p - buf) < hdr_len) {
        p += 15;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        while (*p >= '0' && *p <= '9') {
            cl = cl * 10UL + (ULONG)(*p - '0');
            p++;
        }
        want = hdr_len + cl;
        if (used >= want) {
            return TRUE;
        }
        return FALSE;
    }
    /* No Content-Length: treat headers-only / short body as complete. */
    if (used >= hdr_len + 1UL) {
        return TRUE;
    }
    return FALSE;
}

/*
 * Drain response into a heap buffer (Nami realloc growth).  Returns bytes
 * read, or -1 on TLS error.  Caller frees *out_buf when non-NULL.
 * one_response: stop after one HTTP message (keepalive pipeline).
 */
static LONG
at_browser_drain_body(struct TlsConnection *conn, UBYTE **out_buf,
    ULONG *out_len, BOOL one_response)
{
    UBYTE *buf;
    ULONG alloc;
    ULONG used;
    LONG n;
    LONG rc;
    ULONG loops;

    if (out_buf != NULL) {
        *out_buf = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0;
    }
    buf = NULL;
    alloc = 0;
    used = 0;
    loops = 0;
    for (;;) {
        loops++;
        if (loops > 512UL) {
            free(buf);
            return -1;
        }
        if (used + AT_BROWSER_READ_CHUNK + 1UL > alloc) {
            ULONG na;
            UBYTE *nb;

            na = alloc == 0UL ? 8192UL : alloc * 2UL;
            if (na < used + AT_BROWSER_READ_CHUNK + 1UL) {
                na = used + AT_BROWSER_READ_CHUNK + 1UL;
            }
            if (na > AT_BROWSER_BODY_CAP) {
                na = AT_BROWSER_BODY_CAP;
            }
            if (na <= used + 1UL) {
                break;
            }
            nb = (UBYTE *)realloc(buf, (size_t)na);
            if (nb == NULL) {
                free(buf);
                return -1;
            }
            buf = nb;
            alloc = na;
        }
        rc = at_browser_reattach();
        if (rc != 0) {
            free(buf);
            return -1;
        }
        n = TlsRead(conn, buf + used, alloc - used - 1UL, one_response ? 15 : 30);
        TlsTaskDetach();
        if (at_tls_ok(n)) {
            used += (ULONG)n;
            buf[used] = '\0';
            if (at_browser_response_complete(buf, used, one_response)) {
                break;
            }
            if (used + 1UL >= alloc || used >= AT_BROWSER_BODY_CAP - 1UL) {
                break;
            }
            continue;
        }
        if (n == 0) {
            break;
        }
        if (at_tls_want(n)) {
            if (one_response && used > 0UL
                && at_browser_response_complete(buf, used, TRUE)) {
                break;
            }
            continue;
        }
        if (used > 0UL
            && (n == ERROR_TLS_READ_FAILED || n == ERROR_TLS_IO
                || n == ERROR_TLS_PROTOCOL)) {
            break;
        }
        free(buf);
        return -1;
    }
    if (out_buf != NULL) {
        *out_buf = buf;
    } else {
        free(buf);
    }
    if (out_len != NULL) {
        *out_len = used;
    }
    return (LONG)used;
}

static BOOL
at_browser_one_hop(STRPTR host, STRPTR path, ULONG hop_id)
{
    struct TlsConnection *conn;
    LONG sock;
    LONG rc;
    UBYTE *body;
    ULONG blen;
    char label[64];

    sprintf(label, "browser hop %lu", (unsigned long)hop_id);
    at_step(label);

    if (!at_memlist_probe(label)) {
        return FALSE;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock)) {
        at_note(label, FALSE, (STRPTR)"TCP connect");
        return FALSE;
    }

    /*
     * amihttp ht_ssl_create: NewTlsConnection(NULL) when VERIFY_NONE /
     * no CA path — connection owns an ephemeral context.
     */
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        CloseSocket(sock);
        at_note(label, FALSE, (STRPTR)"NewTlsConnection");
        return FALSE;
    }
    rc = at_attach_socket(conn, sock, host, ATSSL_VERIFY_NONE, FALSE);
    if (rc != 0) {
        CloseSocket(sock);
        DisposeTlsConnection(conn);
        at_note_code(label, rc);
        return FALSE;
    }

    rc = at_browser_write_get(conn, host, path, FALSE);
    if (!at_tls_ok(rc)) {
        TlsShutdown(conn);
        CloseSocket(sock);
        DisposeTlsConnection(conn);
        at_note_code(label, rc);
        return FALSE;
    }

    body = NULL;
    blen = 0;
    rc = at_browser_drain_body(conn, &body, &blen, FALSE);
    TlsShutdown(conn);
    CloseSocket(sock);
    DisposeTlsConnection(conn);

    if (rc < 0) {
        free(body);
        at_note(label, FALSE, (STRPTR)"body drain");
        return FALSE;
    }
    at_dbg("hop %lu path=%s bytes=%lu",
        (unsigned long)hop_id, (char *)path, (unsigned long)blen);
    free(body);

    if (!at_memlist_probe(label)) {
        return FALSE;
    }
    at_note(label, TRUE, path);
    return TRUE;
}

static BOOL
at_browser_keepalive_pipeline(STRPTR host)
{
    struct TlsConnection *conn;
    LONG sock;
    LONG rc;
    UBYTE *body;
    ULONG blen;
    ULONG i;
    static const char *paths[AT_BROWSER_PATHS];

    paths[0] = "/";
    paths[1] = "/robots.txt";
    paths[2] = "/favicon.ico";
    paths[3] = "/";
    paths[4] = "/";

    at_step("browser keepalive pipeline");
    if (!at_memlist_probe((STRPTR)"keepalive before")) {
        return FALSE;
    }
    if (!at_tcp_connect(host, ATLS_TEST_HTTPS_PORT, &sock)) {
        at_note("browser keepalive", FALSE, (STRPTR)"TCP connect");
        return FALSE;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        CloseSocket(sock);
        at_note("browser keepalive", FALSE, (STRPTR)"NewTlsConnection");
        return FALSE;
    }
    rc = at_attach_socket(conn, sock, host, ATSSL_VERIFY_NONE, FALSE);
    if (rc != 0) {
        CloseSocket(sock);
        DisposeTlsConnection(conn);
        at_note_code("browser keepalive attach", rc);
        return FALSE;
    }

    for (i = 0; i < AT_BROWSER_PATHS; i++) {
        char hop[48];

        sprintf(hop, "keepalive GET %lu", (unsigned long)(i + 1UL));
        rc = at_browser_write_get(conn, host, (STRPTR)paths[i], TRUE);
        if (!at_tls_ok(rc)) {
            TlsShutdown(conn);
            CloseSocket(sock);
            DisposeTlsConnection(conn);
            at_note_code(hop, rc);
            return FALSE;
        }
        body = NULL;
        blen = 0;
        rc = at_browser_drain_body(conn, &body, &blen, TRUE);
        at_dbg("%s path=%s bytes=%lu", hop, paths[i], (unsigned long)blen);
        free(body);
        if (rc < 0) {
            TlsShutdown(conn);
            CloseSocket(sock);
            DisposeTlsConnection(conn);
            at_note(hop, FALSE, (STRPTR)"drain");
            return FALSE;
        }
        if (!at_memlist_probe(hop)) {
            TlsShutdown(conn);
            CloseSocket(sock);
            DisposeTlsConnection(conn);
            return FALSE;
        }
        /*
         * HTTP/1.1 responses without Content-Length may leave the parser
         * stuck; if the peer closed, stop the pipeline as success so far.
         */
        if (blen == 0UL && i > 0UL) {
            break;
        }
    }

    TlsShutdown(conn);
    CloseSocket(sock);
    DisposeTlsConnection(conn);
    if (!at_memlist_probe((STRPTR)"keepalive after")) {
        return FALSE;
    }
    at_note("browser keepalive pipeline", TRUE, NULL);
    return TRUE;
}

#ifdef ATLS_TEST_USE_AMIHTTP
/*
 * Exact NamiNetOpen / nami_perform_sync shape through amihttp.library
 * (which opens amitls for HTTPS).  VERIFY_NONE + keepalive + drain body.
 */
static UBYTE *
at_amihttp_read_body(struct HttpTransaction *txn, ULONG *outLen)
{
    UBYTE *buf;
    ULONG alloc;
    ULONG used;
    LONG n;

    if (outLen != NULL) {
        *outLen = 0;
    }
    if (txn == NULL) {
        return NULL;
    }
    buf = NULL;
    alloc = 0;
    used = 0;
    for (;;) {
        if (used + AT_BROWSER_READ_CHUNK + 1UL > alloc) {
            ULONG na;
            UBYTE *nb;

            na = alloc == 0UL ? 8192UL : alloc * 2UL;
            if (na < used + AT_BROWSER_READ_CHUNK + 1UL) {
                na = used + AT_BROWSER_READ_CHUNK + 1UL;
            }
            if (na > AT_BROWSER_BODY_CAP) {
                na = AT_BROWSER_BODY_CAP;
            }
            if (na <= used + 1UL) {
                break;
            }
            nb = (UBYTE *)realloc(buf, (size_t)na);
            if (nb == NULL) {
                free(buf);
                return NULL;
            }
            buf = nb;
            alloc = na;
        }
        n = HttpTransactionReadBody(txn, buf + used, alloc - used - 1UL);
        if (n < 0) {
            free(buf);
            return NULL;
        }
        if (n == 0) {
            break;
        }
        used += (ULONG)n;
        if (used + 1UL >= AT_BROWSER_BODY_CAP) {
            break;
        }
    }
    if (buf == NULL) {
        return NULL;
    }
    buf[used] = '\0';
    if (outLen != NULL) {
        *outLen = used;
    }
    return buf;
}

static BOOL
at_test_browser_amihttp(STRPTR host)
{
    struct HttpSession *session;
    struct HttpTransaction *txn;
    UBYTE *body;
    ULONG blen;
    LONG status;
    LONG rv;
    ULONG i;
    char url[320];
    static const char *paths[AT_BROWSER_PATHS];

    paths[0] = "/";
    paths[1] = "/";
    paths[2] = "/robots.txt";
    paths[3] = "/favicon.ico";
    paths[4] = "/";

    at_step("Nami/amihttp.library browser sim");
    HttpBase = OpenLibrary((STRPTR)AMIHTTPNAME, AMIHTTPVERSION);
    if (HttpBase == NULL) {
        at_note("OpenLibrary(amihttp.library)", FALSE, (STRPTR)"not found");
        return FALSE;
    }
    at_note("OpenLibrary(amihttp.library)", TRUE, NULL);
    if (!at_memlist_probe((STRPTR)"amihttp after open")) {
        CloseLibrary(HttpBase);
        HttpBase = NULL;
        return FALSE;
    }

    session = NewHttpSession();
    if (session == NULL) {
        at_note("NewHttpSession", FALSE, NULL);
        CloseLibrary(HttpBase);
        HttpBase = NULL;
        return FALSE;
    }
    /* Mirror nami_session_configure (VERIFY_NONE, keepalive, no auto-redir). */
    rv = SetHttpSessionAttrs(
        session,
        HTSA_USERAGENT, (ULONG)"ATlsTest/1.2 (Nami-sim; amihttp)",
        HTSA_FOLLOW_REDIRECTS, (ULONG)FALSE,
        HTSA_MAX_REDIRECTS, (ULONG)10,
        HTSA_KEEPALIVE, (ULONG)TRUE,
        HTSA_CONNECT_TIMEOUT, (ULONG)15,
        HTSA_READ_TIMEOUT, (ULONG)30,
        HTSA_TOTAL_TIMEOUT, (ULONG)45,
        HTSA_SSL_VERIFY, (ULONG)HTSSL_VERIFY_NONE,
        TAG_DONE);
    if (!rv) {
        at_note_code("SetHttpSessionAttrs", HttpError());
        DisposeHttpSession(session);
        CloseLibrary(HttpBase);
        HttpBase = NULL;
        return FALSE;
    }

    for (i = 0; i < AT_BROWSER_PATHS; i++) {
        char label[64];

        sprintf(label, "amihttp GET %lu", (unsigned long)(i + 1UL));
        at_step(label);
        sprintf(url, "https://%s%s", (char *)host, paths[i]);
        at_dbg("%s %s", label, url);
        if (!at_memlist_probe(label)) {
            DisposeHttpSession(session);
            CloseLibrary(HttpBase);
            HttpBase = NULL;
            return FALSE;
        }
        txn = NewHttpTransaction(session);
        if (txn == NULL) {
            at_note(label, FALSE, (STRPTR)"NewHttpTransaction");
            DisposeHttpSession(session);
            CloseLibrary(HttpBase);
            HttpBase = NULL;
            return FALSE;
        }
        rv = SetHttpTransactionAttrs(
            txn,
            HTTA_URL, (ULONG)url,
            HTTA_METHOD, (ULONG)"GET",
            TAG_DONE);
        if (!rv) {
            DisposeHttpTransaction(txn);
            at_note_code(label, HttpError());
            DisposeHttpSession(session);
            CloseLibrary(HttpBase);
            HttpBase = NULL;
            return FALSE;
        }
        rv = HttpTransactionPerform(txn);
        if (!rv) {
            DisposeHttpTransaction(txn);
            at_note_code(label, HttpError());
            DisposeHttpSession(session);
            CloseLibrary(HttpBase);
            HttpBase = NULL;
            return FALSE;
        }
        status = HttpTransactionGetStatusCode(txn);
        body = at_amihttp_read_body(txn, &blen);
        DisposeHttpTransaction(txn);
        at_dbg("%s status=%ld bytes=%lu", label, (long)status,
            (unsigned long)blen);
        free(body);
        if (!at_memlist_probe(label)) {
            DisposeHttpSession(session);
            CloseLibrary(HttpBase);
            HttpBase = NULL;
            return FALSE;
        }
        at_note(label, TRUE, (STRPTR)url);
    }

    DisposeHttpSession(session);
    if (!at_memlist_probe((STRPTR)"amihttp after session")) {
        CloseLibrary(HttpBase);
        HttpBase = NULL;
        return FALSE;
    }
    CloseLibrary(HttpBase);
    HttpBase = NULL;
    at_note("Nami/amihttp.library browser sim", TRUE, host);
    return TRUE;
}
#endif /* ATLS_TEST_USE_AMIHTTP */

static VOID
at_test_browser_nami_sim(STRPTR host_arg)
{
    char hostbuf[256];
    STRPTR host;
    ULONG i;
    BOOL ok;
    static const char *paths[AT_BROWSER_PATHS];

    paths[0] = "/";
    paths[1] = "/";
    paths[2] = "/robots.txt";
    paths[3] = "/favicon.ico";
    paths[4] = "/";

    host = at_normalize_host(host_arg, hostbuf, (ULONG)sizeof(hostbuf));
    if (host[0] == '\0') {
        at_note("browser sim", FALSE, (STRPTR)"no host");
        return;
    }
    at_dbg("browser host=%s", (char *)host);

#ifdef ATLS_TEST_USE_AMIHTTP
    /*
     * Prefer the real Nami stack (amihttp opens amitls).  Fall through to
     * the direct amitls sim if amihttp.library is missing.
     */
    if (at_test_browser_amihttp(host)) {
        return;
    }
    at_log((STRPTR)"(amihttp path failed/missing; falling back to amitls sim)");
#endif

    at_step("Nami/amihttp browser sim (amitls)");
    if (!at_ensure_test_socket()) {
        return;
    }
    if (!at_ensure_task_attached()) {
        return;
    }
    if (!at_memlist_probe((STRPTR)"browser session start")) {
        TlsTaskDetach();
        return;
    }

    /*
     * Phase 1: sequential short connections — Nami document + subresource
     * fetches when the keep-alive pool misses (or Connection: close).
     */
    ok = TRUE;
    for (i = 0; i < AT_BROWSER_PATHS; i++) {
        if (!at_browser_one_hop(host, (STRPTR)paths[i], i + 1UL)) {
            ok = FALSE;
            break;
        }
    }
    if (ok) {
        at_note("browser sequential hops", TRUE, NULL);
    }

    /*
     * Phase 2: one TLS connection, several GETs — amihttp HTSA_KEEPALIVE
     * pool reuse on the same host/scheme/port.
     */
    if (ok) {
        if (!at_browser_keepalive_pipeline(host)) {
            ok = FALSE;
        }
    }

    if (!at_memlist_probe((STRPTR)"browser session end")) {
        ok = FALSE;
    }
    TlsTaskDetach();

    if (ok) {
        at_note("Nami/amihttp browser sim", TRUE, host);
    }
}

/*
 * OpenLib / library-base LVOs: catch __asm A6 peeped to A0 and memlist
 * smash before any live HTTPS.  AvailMem walks Exec's free list; a bad
 * earlier FreeMem or OpenLib store Alerts here instead of mid-handshake.
 */
static VOID
at_test_library_node(VOID)
{
    struct Library *lib;
    char buf[96];

    at_step("Library node fields");
    lib = TlsBase;
    if (lib == NULL) {
        at_note("Library node", FALSE, (STRPTR)"NULL TlsBase");
        return;
    }
    if (lib->lib_IdString == NULL
        || strstr((char *)lib->lib_IdString, "amitls") == NULL) {
        at_note("Library IdString", FALSE, lib->lib_IdString);
        return;
    }
    at_note("Library IdString", TRUE, lib->lib_IdString);

    if (lib->lib_Version < AMITLSVERSION) {
        sprintf(buf, "version %u", (unsigned)lib->lib_Version);
        at_note("Library Version", FALSE, (STRPTR)buf);
        return;
    }
    at_note("Library Version", TRUE, NULL);

    if (lib->lib_NegSize < 6 || (lib->lib_NegSize & 1) != 0
        || lib->lib_PosSize < (UWORD)sizeof(struct Library)
        || (lib->lib_PosSize & 1) != 0) {
        sprintf(buf, "neg=%u pos=%u", (unsigned)lib->lib_NegSize,
            (unsigned)lib->lib_PosSize);
        at_note("Library NegSize/PosSize", FALSE, (STRPTR)buf);
        return;
    }
    at_note("Library NegSize/PosSize", TRUE, NULL);

    if (lib->lib_OpenCnt < 1) {
        at_note("Library OpenCnt", FALSE, (STRPTR)"<1");
        return;
    }
    at_note("Library OpenCnt", TRUE, NULL);
}

static VOID
at_test_nested_open(VOID)
{
    struct Library *again;
    UWORD before;
    UWORD mid;
    UWORD after;

    at_step("Nested OpenLibrary OpenCnt");
    before = TlsBase->lib_OpenCnt;
    again = OpenLibrary((STRPTR)AMITLSNAME, AMITLSVERSION);
    if (again == NULL) {
        at_note("Nested OpenLibrary", FALSE, (STRPTR)"NULL");
        return;
    }
    if (again != TlsBase) {
        at_note("Nested OpenLibrary same base", FALSE, NULL);
        CloseLibrary(again);
        return;
    }
    mid = TlsBase->lib_OpenCnt;
    if (mid != (UWORD)(before + 1)) {
        char buf[64];

        sprintf(buf, "before=%u mid=%u", (unsigned)before, (unsigned)mid);
        at_note("Nested OpenCnt bump", FALSE, (STRPTR)buf);
        CloseLibrary(again);
        return;
    }
    CloseLibrary(again);
    after = TlsBase->lib_OpenCnt;
    if (after != before) {
        char buf[64];

        sprintf(buf, "before=%u after=%u", (unsigned)before, (unsigned)after);
        at_note("Nested OpenCnt restore", FALSE, (STRPTR)buf);
        return;
    }
    at_note("Nested OpenLibrary OpenCnt", TRUE, NULL);
}

static VOID
at_test_libbase_lvos(VOID)
{
    struct TagItem tags[2];
    LONG rc;

    at_step("A6 libbase LVOs (TlsBaseTagsA / TlsError)");
    tags[0].ti_Tag = ATBT_SSL_VERIFY;
    tags[0].ti_Data = (ULONG)ATSSL_VERIFY_PEER;
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    rc = TlsBaseTagsA(tags);
    if (rc != 0) {
        at_note_code("TlsBaseTagsA (PEER)", rc);
        return;
    }
    if (TlsError() != 0) {
        at_note_code("TlsError after tags", TlsError());
        return;
    }
    /* Force a bootstrap error through an A6-bearing LVO, then clear it. */
    rc = SetTlsContextAttrsA(NULL, tags);
    if (rc != ERROR_TLS_INVALID_HANDLE) {
        at_note_code("SetTlsContextAttrsA(NULL)", rc);
        return;
    }
    if (TlsError() != ERROR_TLS_INVALID_HANDLE) {
        at_note_code("TlsError after bad attrs", TlsError());
        return;
    }
    tags[0].ti_Data = (ULONG)ATSSL_VERIFY_NONE;
    rc = TlsBaseTagsA(tags);
    if (rc != 0 || TlsError() != 0) {
        at_note_code("TlsBaseTagsA clear", rc != 0 ? rc : TlsError());
        return;
    }
    at_note("A6 libbase LVOs", TRUE, (STRPTR)"tags+TlsError");
}

static VOID
at_test_memlist_churn(VOID)
{
    ULONG free0;
    ULONG large0;
    ULONG free1;
    ULONG large1;
    struct TlsContext *ctx;
    struct TlsConnection *conn;
    int i;

    at_step("Memlist churn + AvailMem");
    free0 = AvailMem(MEMF_ANY);
    large0 = AvailMem(MEMF_ANY | MEMF_LARGEST);
    at_dbg("AvailMem before churn free=%lu largest=%lu",
        (unsigned long)free0, (unsigned long)large0);
    if (free0 == 0UL) {
        at_note("AvailMem before churn", FALSE, (STRPTR)"zero free");
        return;
    }
    if (large0 == 0UL || large0 > free0) {
        at_note("AvailMem before churn", FALSE, (STRPTR)"largest");
        return;
    }

    for (i = 0; i < 32; i++) {
        ctx = NewTlsContextA(NULL);
        if (ctx == NULL) {
            at_note("Memlist NewTlsContext", FALSE, NULL);
            return;
        }
        DisposeTlsContext(ctx);
    }

    if (!at_ensure_task_attached()) {
        return;
    }
    for (i = 0; i < 16; i++) {
        conn = NewTlsConnection(NULL);
        if (conn == NULL) {
            TlsTaskDetach();
            at_note("Memlist NewTlsConnection", FALSE, NULL);
            return;
        }
        DisposeTlsConnection(conn);
    }
    TlsTaskDetach();

    /*
     * Exec walks the free list here.  A smashed header from OpenLib or a
     * bad FreeMem trips the sanity Alert instead of returning quietly.
     */
    free1 = AvailMem(MEMF_ANY);
    large1 = AvailMem(MEMF_ANY | MEMF_LARGEST);
    at_dbg("AvailMem after churn free=%lu largest=%lu",
        (unsigned long)free1, (unsigned long)large1);
    if (free1 == 0UL || large1 == 0UL || large1 > free1) {
        at_note("AvailMem after churn", FALSE, (STRPTR)"corrupt/empty");
        return;
    }
    if (free0 > free1 + (256UL * 1024UL)) {
        at_note("AvailMem after churn", FALSE, (STRPTR)"large leak");
        return;
    }
    at_note("Memlist churn + AvailMem", TRUE, NULL);
}

static VOID
at_test_engine_entropy_avail(VOID)
{
    ULONG free0;
    ULONG large0;
    ULONG free1;
    ULONG large1;
    struct TlsConnection *conn;
    LONG rc;

    at_step("Engine attach AvailMem (entropy path)");
    free0 = AvailMem(MEMF_ANY);
    large0 = AvailMem(MEMF_ANY | MEMF_LARGEST);
    if (free0 == 0UL || large0 == 0UL) {
        at_note("AvailMem before engine", FALSE, (STRPTR)"zero");
        return;
    }

    if (!at_ensure_task_attached()) {
        return;
    }
    conn = NewTlsConnection(NULL);
    if (conn == NULL) {
        TlsTaskDetach();
        at_note("Engine NewTlsConnection", FALSE, (STRPTR)"NULL");
        return;
    }
    /*
     * TlsAttachSocket runs atls_engine_attach → Mbed TLS setup → platform
     * get_entropy → AvailMem.  That is the same call site that Alerts when
     * the free list was smashed earlier (or during setup itself).
     */
    rc = at_attach_socket(conn, 1, (STRPTR)"localhost", ATSSL_VERIFY_NONE, FALSE);
    free1 = AvailMem(MEMF_ANY);
    large1 = AvailMem(MEMF_ANY | MEMF_LARGEST);
    at_dbg("attach rc=%ld AvailMem free=%lu largest=%lu",
        (long)rc, (unsigned long)free1, (unsigned long)large1);

    DisposeTlsConnection(conn);
    TlsTaskDetach();

    if (free1 == 0UL || large1 == 0UL || large1 > free1) {
        at_note("Engine AvailMem after attach", FALSE, (STRPTR)"corrupt/empty");
        return;
    }
    /*
     * Attach may fail on dummy fd=1 after setup; success or a clean TLS
     * error both prove entropy/AvailMem ran without an Alert.
     */
    if (rc != 0 && rc != ERROR_TLS_HANDSHAKE && rc != ERROR_TLS_IO
        && rc != ERROR_TLS_CONNECT_FAILED && rc != ERROR_TLS_WRITE_FAILED
        && rc != ERROR_TLS_OUT_OF_MEMORY) {
        at_note_code("Engine attach", rc);
        return;
    }
    at_note("Engine attach AvailMem", TRUE, (STRPTR)"entropy walked memlist");
}

static VOID
at_test_reopen_library(VOID)
{
    UWORD ver_before;
    char id_copy[96];

    at_step("CloseLibrary + OpenLibrary reopen");
    ver_before = TlsBase->lib_Version;
    id_copy[0] = '\0';
    if (TlsBase->lib_IdString != NULL) {
        strncpy(id_copy, (char *)TlsBase->lib_IdString, sizeof(id_copy) - 1);
        id_copy[sizeof(id_copy) - 1] = '\0';
    }
    CloseLibrary(TlsBase);
    TlsBase = NULL;

    TlsBase = OpenLibrary((STRPTR)AMITLSNAME, AMITLSVERSION);
    if (TlsBase == NULL) {
        at_note("Reopen amitls.library", FALSE, (STRPTR)"NULL");
        return;
    }
    if (TlsBase->lib_OpenCnt < 1) {
        at_note("Reopen OpenCnt", FALSE, (STRPTR)"<1");
        return;
    }
    if (TlsBase->lib_Version != ver_before) {
        at_note("Reopen Version", FALSE, NULL);
        return;
    }
    if (TlsBase->lib_IdString == NULL
        || strstr((char *)TlsBase->lib_IdString, "amitls") == NULL) {
        at_note("Reopen IdString", FALSE, TlsBase->lib_IdString);
        return;
    }
    if (id_copy[0] != '\0'
        && strcmp((char *)TlsBase->lib_IdString, id_copy) != 0) {
        at_note("Reopen IdString match", FALSE, TlsBase->lib_IdString);
        return;
    }
    at_note("Close+OpenLibrary reopen", TRUE, NULL);
}

static VOID
at_run_offline(VOID)
{
    at_clear_base_ca_path();
    if (!at_install_test_ca()) {
        at_log((STRPTR)"(test CA install to RAM: failed; try testdata/)");
    }
    at_test_library_node();
    at_test_nested_open();
    at_test_libbase_lvos();
    /*
     * Require-task check before memlist/engine (those call TlsTaskAttach).
     * CloseLibrary does not Expunge without LIBF_DELEXP, so a leftover task
     * record survives reopen and would make this check succeed wrongly.
     */
    at_test_attach_requires_task();
    at_test_memlist_churn();
    at_test_engine_entropy_avail();
    at_test_reopen_library();
    at_test_error_strings();
    at_test_base_tags();
    at_test_task_attach();
    at_test_task_refcount();
    at_test_context();
    at_test_context_ca_path();
    at_test_dual_connections();
    at_test_connection_handles();
    at_test_tls_ok_semantics();
    at_test_verify_peer_no_ca();
    at_test_verify_peer_missing_ca();
    at_test_trust_pem_bundle_attach();
    at_test_cacert_bundle_load();
    at_test_deferred_handshake_offline();
    at_test_conn_vs_bootstrap_error();
    at_test_nonblocking_attach_tag();
    at_test_get_peer_cert_no_handshake();
    at_test_trust_store_stubs();
    at_test_atbt_ca_bundle_attach();
}

int
main(int argc, char **argv)
{
    STRPTR live_host;
    int i;

    at_pass = 0;
    at_fail = 0;
    at_step_id = 0;
    at_quiet = FALSE;
    at_verbose = FALSE;
    at_bench_mode = FALSE;
    at_bench_only = FALSE;
    at_bench_iters = 3UL;
    at_browser_mode = FALSE;
    at_browser_only = FALSE;
    at_ca_path = NULL;
    at_live_verify = FALSE;
    live_host = NULL;

    for (i = 1; i < argc; i++) {
        if (argv[i] != NULL && strcmp(argv[i], "-q") == 0) {
            at_quiet = TRUE;
            at_verbose = FALSE;
        } else if (argv[i] != NULL && strcmp(argv[i], "-v") == 0) {
            at_verbose = TRUE;
            at_quiet = FALSE;
        } else if (argv[i] != NULL && strcmp(argv[i], "-bench-only") == 0) {
            at_bench_mode = TRUE;
            at_bench_only = TRUE;
        } else if (argv[i] != NULL && strcmp(argv[i], "-browser-only") == 0) {
            at_browser_mode = TRUE;
            at_browser_only = TRUE;
        } else if (argv[i] != NULL && strcmp(argv[i], "-browser") == 0) {
            at_browser_mode = TRUE;
        } else if (argv[i] != NULL && strcmp(argv[i], "-bench") == 0) {
            at_bench_mode = TRUE;
            if (i + 1 < argc && argv[i + 1] != NULL
                && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') {
                ULONG n;

                n = (ULONG)strtoul(argv[i + 1], NULL, 10);
                if (n > 0UL) {
                    at_bench_iters = n;
                    i++;
                }
            }
        } else if (argv[i] != NULL && strcmp(argv[i], "-verify") == 0) {
            at_live_verify = TRUE;
        } else if (argv[i] != NULL && strcmp(argv[i], "-ca") == 0) {
            if (i + 1 < argc && argv[i + 1] != NULL) {
                i++;
                at_ca_path = (STRPTR)argv[i];
                at_live_verify = TRUE;
            }
        } else if (argv[i] != NULL && strcmp(argv[i], "TEST") == 0) {
            /* offline only (AGet-style alias) */
        } else if (live_host == NULL && argv[i] != NULL && argv[i][0] != '\0'
            && argv[i][0] != '-') {
            live_host = (STRPTR)argv[i];
        }
    }

    if (!at_quiet && !at_bench_only) {
        at_printf("ATlsTest: 1.4 smoke harness%s%s%s\n",
            at_verbose ? (STRPTR)" (verbose)" : (STRPTR)"",
            at_browser_only ? (STRPTR)" [browser-only]" :
                (at_browser_mode ? (STRPTR)" [browser]" : (STRPTR)""),
            live_host != NULL ? (STRPTR)" +live" : (STRPTR)"");
    }

    if (!at_open_libs()) {
        at_printf("ATlsTest: %lu passed, %lu failed (library missing)\n",
            at_pass, at_fail);
        return 20;
    }

    if (at_bench_mode) {
        at_run_bench(live_host);
    }

    if (at_bench_only) {
        at_close_libs();
        return 0;
    }

    if (!at_browser_only) {
        at_run_offline();
    }

    if (live_host != NULL) {
        BOOL live_ok;

        /*
         * Any hostname run includes the Nami-shaped multi-fetch stress
         * (-browser / -browser-only still force it alone or skip offline).
         * A plain "ATlsTest www.google.com" must hit that path; the old
         * single-GET live suite alone did not reproduce browser memlist
         * damage.
         */
        if (at_browser_only) {
            at_test_browser_nami_sim(live_host);
        } else {
            live_ok = FALSE;
            if (!at_browser_mode) {
                if (at_live_verify && at_ca_path != NULL) {
                    live_ok = at_https_exchange(live_host, ATSSL_VERIFY_PEER,
                        at_ca_path, (STRPTR)"HTTPS GET verified", TRUE, TRUE);
                } else {
                    live_ok = at_https_exchange(live_host, ATSSL_VERIFY_NONE,
                        NULL, (STRPTR)"HTTPS GET", TRUE, TRUE);
                }
                if (!at_live_verify || live_ok) {
                    at_test_https_wrong_ca(live_host);
                    at_test_https_dual(live_host);
                } else if (!at_quiet) {
                    at_log((STRPTR)
                        "(skip wrong-CA/dual live after verify failure)");
                }
            }
            at_test_browser_nami_sim(live_host);
        }
    } else if (at_browser_mode) {
        if (!at_quiet) {
            at_printf("ATlsTest: -browser needs a hostname\n");
        }
    } else if (!at_quiet) {
        at_printf("ATlsTest: (skip live HTTPS; pass hostname as argv)\n");
    }

    at_close_libs();

    at_printf("ATlsTest: %lu passed, %lu failed\n", at_pass, at_fail);

    if (at_fail > 0) {
        return 10;
    }
    return 0;
}
