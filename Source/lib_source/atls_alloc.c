/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_alloc.c - AllocMem helpers for amitls.library
 */


#include <exec/types.h>
#include <exec/memory.h>

#include <proto/exec.h>

#include "private/atls_internal.h"

STRPTR
atls_strdup(STRPTR s)
{
    STRPTR d;
    ULONG n;
    ULONG i;

    if (s == NULL) {
        return NULL;
    }
    n = 0;
    while (s[n] != 0) {
        n++;
    }
    n++;
    /* AllocVec: atls_free_str() cannot know the size (FreeMem(s, 0) leaked). */
    d = (STRPTR)AllocVec(n, MEMF_CLEAR);
    if (d == NULL) {
        return NULL;
    }
    for (i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return d;
}

VOID
atls_free_str(STRPTR s)
{
    if (s != NULL) {
        FreeVec(s);
    }
}

VOID
atls_peer_cert_clear(struct TlsConnection *conn)
{
    if (conn == NULL) {
        return;
    }
    atls_free_str(conn->tc_CertSubject);
    atls_free_str(conn->tc_CertIssuer);
    atls_free_str(conn->tc_CertCommonName);
    atls_free_str(conn->tc_CertNotBefore);
    atls_free_str(conn->tc_CertNotAfter);
    atls_free_str(conn->tc_CertSerial);
    conn->tc_CertSubject = NULL;
    conn->tc_CertIssuer = NULL;
    conn->tc_CertCommonName = NULL;
    conn->tc_CertNotBefore = NULL;
    conn->tc_CertNotAfter = NULL;
    conn->tc_CertSerial = NULL;
    conn->tc_CertPresent = FALSE;
    conn->tc_CertVerifyResult = 0;
}

VOID
atls_peer_cert_copy(struct TlsPeerCert *dst, struct TlsConnection *conn)
{
    if (dst == NULL || conn == NULL) {
        return;
    }
    dst->tpc_Subject = atls_strdup(conn->tc_CertSubject);
    dst->tpc_Issuer = atls_strdup(conn->tc_CertIssuer);
    dst->tpc_CommonName = atls_strdup(conn->tc_CertCommonName);
    dst->tpc_NotBefore = atls_strdup(conn->tc_CertNotBefore);
    dst->tpc_NotAfter = atls_strdup(conn->tc_CertNotAfter);
    dst->tpc_Serial = atls_strdup(conn->tc_CertSerial);
    dst->tpc_VerifyResult = conn->tc_CertVerifyResult;
}

VOID
atls_peer_cert_info_clear(struct TlsPeerCertInfo *info)
{
    if (info == NULL) {
        return;
    }
    atls_free_str(info->tpi_Subject);
    atls_free_str(info->tpi_Issuer);
    atls_free_str(info->tpi_CommonName);
    atls_free_str(info->tpi_NotBefore);
    atls_free_str(info->tpi_NotAfter);
    atls_free_str(info->tpi_Serial);
    atls_free_str(info->tpi_SubjectAltNames);
    atls_free_str(info->tpi_SignatureAlg);
    atls_free_str(info->tpi_PublicKeyAlg);
    atls_free_str(info->tpi_FingerprintSHA256);
    if (info->tpi_Der != NULL) {
        FreeVec(info->tpi_Der);
    }
    info->tpi_Subject = NULL;
    info->tpi_Issuer = NULL;
    info->tpi_CommonName = NULL;
    info->tpi_NotBefore = NULL;
    info->tpi_NotAfter = NULL;
    info->tpi_Serial = NULL;
    info->tpi_SubjectAltNames = NULL;
    info->tpi_SignatureAlg = NULL;
    info->tpi_PublicKeyAlg = NULL;
    info->tpi_FingerprintSHA256 = NULL;
    info->tpi_Der = NULL;
    info->tpi_DerLen = 0;
    info->tpi_PublicKeyBits = 0;
    info->tpi_VerifyResult = 0;
    info->tpi_Index = 0;
}

VOID
atls_session_info_clear(struct TlsSessionInfo *info)
{
    if (info == NULL) {
        return;
    }
    atls_free_str(info->tsi_Protocol);
    atls_free_str(info->tsi_CipherSuite);
    atls_free_str(info->tsi_Alpn);
    atls_free_str(info->tsi_Hostname);
    info->tsi_Protocol = NULL;
    info->tsi_CipherSuite = NULL;
    info->tsi_Alpn = NULL;
    info->tsi_Hostname = NULL;
}
