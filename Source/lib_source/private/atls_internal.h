/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_internal.h - Private structures and helpers for amitls.library
 */

#ifndef ATLS_PRIVATE_ATLS_INTERNAL_H
#define ATLS_PRIVATE_ATLS_INTERNAL_H

#ifndef EXEC_TYPES_H
#include <exec/types.h>
#endif
#ifndef EXEC_LISTS_H
#include <exec/lists.h>
#endif
#ifndef UTILITY_TAGITEM_H
#include <utility/tagitem.h>
#endif
#ifndef UTILITY_HOOKS_H
#include <utility/hooks.h>
#endif

#include "private/amitlsbase.h"
#include <libraries/amitls.h>

struct TlsTaskState
{
    struct Node     tts_Node;
    struct Task    *tts_Task;
    ULONG           tts_RefCount;
    struct Library *tts_SocketBase;
    APTR            tts_ErrnoPtr;
};

struct TlsContext
{
    struct AmiTlsBase  *tx_Parent;
    ULONG               tx_SslVerify;
    ULONG               tx_CipherPolicy;
    STRPTR              tx_Alpn;
    STRPTR              tx_CABundlePath;
    struct Hook        *tx_CertHook;
    APTR                tx_Trust;
    BOOL                tx_TrustShared;
};

struct TlsConnection
{
    struct TlsContext  *tc_Context;
    STRPTR              tc_Hostname;
    LONG                tc_Sock;
    struct Library     *tc_SocketBase;
    APTR                tc_ErrnoPtr;
    BOOL                tc_NonBlocking;
    BOOL                tc_ExternalWait;
    BOOL                tc_HandshakeDone;
    BOOL                tc_ShutdownDone;
    LONG                tc_LastError;
    BOOL                tc_CertPresent;
    STRPTR              tc_CertSubject;
    STRPTR              tc_CertIssuer;
    STRPTR              tc_CertCommonName;
    STRPTR              tc_CertNotBefore;
    STRPTR              tc_CertNotAfter;
    STRPTR              tc_CertSerial;
    LONG                tc_CertVerifyResult;
    LONG                tc_LastBrErr;
    BOOL                tc_OwnsContext;
    struct AtlsEngineState *tc_Engine;
};

extern struct AmiTlsBase *TlsBase;

VOID atls_sync_proto_bases(struct AmiTlsBase *base);
BOOL atls_rc_is_error(LONG rc);
BOOL atls_rc_is_want(LONG rc);
VOID atls_lvo_bind(struct AmiTlsBase *base);
VOID atls_set_error(struct AmiTlsBase *base, LONG code);
STRPTR atls_get_error_string(LONG code);
STRPTR atls_strdup(STRPTR s);
VOID atls_free_str(STRPTR s);
STRPTR atls_context_ca_path(struct TlsContext *ctx);
STRPTR atls_default_ca_path(struct AmiTlsBase *base);
VOID atls_default_ca_clear(struct AmiTlsBase *base);
VOID atls_trust_clear(struct TlsContext *ctx);
VOID atls_peer_cert_clear(struct TlsConnection *conn);
VOID atls_peer_cert_copy(struct TlsPeerCert *dst, struct TlsConnection *conn);
VOID atls_peer_cert_info_clear(struct TlsPeerCertInfo *info);
VOID atls_session_info_clear(struct TlsSessionInfo *info);

/* Engine-backed inspector fill (Mbed TLS full; BearSSL leaf/basic only). */
LONG atls_engine_peer_cert_info(struct TlsConnection *conn, ULONG index,
    struct TlsPeerCertInfo *info);
ULONG atls_engine_peer_cert_count(struct TlsConnection *conn);
LONG atls_engine_session_info(struct TlsConnection *conn,
    struct TlsSessionInfo *info);

struct TlsTaskState *atls_task_current(struct AmiTlsBase *base);
LONG atls_bind_current_task(struct AmiTlsBase *base);
VOID atls_conn_snapshot_io(struct TlsConnection *conn, struct TlsTaskState *tts);
LONG atls_task_attach(struct AmiTlsBase *base, struct Library *socket_base,
    APTR errno_ptr);
VOID atls_task_detach(struct AmiTlsBase *base);

LONG atls_engine_attach(struct TlsConnection *conn, LONG sock, STRPTR hostname,
    ULONG verify_mode);
LONG atls_engine_handshake(struct TlsConnection *conn, ULONG timeout_secs);
LONG atls_engine_read(struct TlsConnection *conn, APTR buf, ULONG len,
    ULONG timeout_secs);
LONG atls_engine_write(struct TlsConnection *conn, APTR buf, ULONG len);
ULONG atls_engine_pending(struct TlsConnection *conn);
LONG atls_engine_shutdown(struct TlsConnection *conn);
VOID atls_engine_dispose(struct TlsConnection *conn);

/*
 * TLS engine backend (atls_bearssl.c for the VBCC build, atls_mbedtls.c for
 * the AC + Mbed TLS build).  libinit runs once from InitLib after the base
 * semaphores exist; expunge runs from L_CloseLibs and frees anything the
 * engine keeps for the whole library (trust store, crypto state).
 */
LONG atls_engine_libinit(struct AmiTlsBase *base);
VOID atls_engine_expunge(struct AmiTlsBase *base);
/*
 * TRUE while the engine is in use (a library-wide lock held).  ExpungeLib
 * runs under exec's Forbid and must not Wait, so it only tries the locks
 * (AttemptSemaphore) and defers the expunge (LIBF_DELEXP) if this is TRUE.
 */
BOOL atls_engine_busy(struct AmiTlsBase *base);

#ifdef ATLS_ENGINE_WASM
/* wasm_port/atls_wasm.c: CloseLib is about to close the last opener */
VOID atls_wasm_idle(struct AmiTlsBase *base);
#endif

#endif /* ATLS_PRIVATE_ATLS_INTERNAL_H */
