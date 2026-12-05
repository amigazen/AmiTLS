/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_mbedtls.h - Mbed TLS engine state for amitls.library (AC build)
 *
 * Library private.  The VBCC build uses private/atls_bearssl.h for the same
 * struct AtlsEngineState name; amitls_funcs.c only passes the pointer.
 */

#ifndef ATLS_MBEDTLS_H
#define ATLS_MBEDTLS_H

#ifndef EXEC_TYPES_H
#include <exec/types.h>
#endif
#ifndef EXEC_TASKS_H
#include <exec/tasks.h>
#endif

#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

/*
 * Mbed TLS runs on a stack of its own (exec StackSwap): RSA and ECC
 * verification need far more than the 4K a typical caller has.  Override
 * with -DATLS_MB_STACK=n.
 */
#ifndef ATLS_MB_STACK
#define ATLS_MB_STACK 32768UL
#endif

/* TlsRead/TlsHandshake wait this long when the caller passes 0 seconds. */
#ifndef ATLS_MB_DEFAULT_TIMEOUT
#define ATLS_MB_DEFAULT_TIMEOUT 10UL
#endif

#define ATLS_MB_ALPN_MAX 8

struct AtlsMbTrust;

struct AtlsEngineState
{
    mbedtls_ssl_context     mb_ssl;
    mbedtls_ssl_config      mb_conf;
    struct StackSwapStruct  mb_sss;
    UBYTE                  *mb_stack;
    struct AtlsMbTrust     *mb_trust;
    STRPTR                  mb_host;
    STRPTR                  mb_alpn_buf;
    const char             *mb_alpn[ATLS_MB_ALPN_MAX + 1];
    ULONG                   mb_verify;
    UBYTE                   mb_conf_init;
    UBYTE                   mb_ssl_init;
    UBYTE                   mb_active;
    UBYTE                   mb_broken;
    UBYTE                   mb_suppress_alerts;
    UBYTE                   mb_io_failed;
};

/* atls_stack.s: call fn(arg) on the stack described by sss. */
LONG atls_stack_call(struct StackSwapStruct *sss, LONG (*fn)(APTR), APTR arg);

/* atls_mbedtls.c: the engine lock (every Mbed TLS call holds it). */
VOID atls_mb_lock(VOID);
VOID atls_mb_unlock(VOID);

/* atls_mbedtls_trust.c (call with the engine lock held). */
struct TlsContext;
struct AtlsMbTrust *atls_mb_trust_acquire(struct TlsContext *ctx, LONG *rc);
VOID atls_mb_trust_release(struct AtlsMbTrust *t);
mbedtls_x509_crt *atls_mb_trust_chain(struct AtlsMbTrust *t);

/* atls_mbedtls_platform.c */
VOID atls_mb_platform_cleanup(VOID);

#endif /* ATLS_MBEDTLS_H */
