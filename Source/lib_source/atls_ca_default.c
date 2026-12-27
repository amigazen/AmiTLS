/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_ca_default.c - Resolve Assets:Certs/ when no CA bundle path is set
 *
 * Prefer well-known bundle names (cacert.pem, ca-bundle.*), otherwise the
 * first regular file with a certificate-like extension under ATLS_DEFAULT_CA_DIR.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <dos/dos.h>
#include <dos/dosextens.h>

#include <proto/exec.h>
#include <proto/dos.h>

#include <libraries/amitls.h>

#include "private/atls_internal.h"

#ifndef ATLS_CA_PATH_MAX
#define ATLS_CA_PATH_MAX 160
#endif

static const char * const atls_ca_preferred[] = {
    "cacert.pem",
    "ca-bundle.crt",
    "ca-bundle.pem",
    "cert.pem",
    NULL
};

static int
atls_ca_tolower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

static BOOL
atls_ca_has_ext(const char *name, const char *ext)
{
    ULONG nlen;
    ULONG elen;
    ULONG i;

    if (name == NULL || ext == NULL) {
        return FALSE;
    }
    nlen = 0;
    while (name[nlen] != '\0') {
        nlen++;
    }
    elen = 0;
    while (ext[elen] != '\0') {
        elen++;
    }
    if (nlen < elen) {
        return FALSE;
    }
    for (i = 0; i < elen; i++) {
        if (atls_ca_tolower((unsigned char)name[nlen - elen + i]) !=
            atls_ca_tolower((unsigned char)ext[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL
atls_ca_is_cert_file(const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return FALSE;
    }
    if (atls_ca_has_ext(name, ".pem") ||
        atls_ca_has_ext(name, ".crt") ||
        atls_ca_has_ext(name, ".cer") ||
        atls_ca_has_ext(name, ".der")) {
        return TRUE;
    }
    return FALSE;
}

static STRPTR
atls_ca_join(const char *dir, const char *name)
{
    STRPTR path;
    ULONG dlen;
    ULONG nlen;
    ULONG i;
    ULONG j;

    if (dir == NULL || name == NULL) {
        return NULL;
    }
    dlen = 0;
    while (dir[dlen] != '\0') {
        dlen++;
    }
    nlen = 0;
    while (name[nlen] != '\0') {
        nlen++;
    }
    if (dlen + 1 + nlen + 1 > ATLS_CA_PATH_MAX) {
        return NULL;
    }
    path = (STRPTR)AllocVec(dlen + 1 + nlen + 1, MEMF_CLEAR);
    if (path == NULL) {
        return NULL;
    }
    for (i = 0; i < dlen; i++) {
        path[i] = dir[i];
    }
    if (dlen > 0 && dir[dlen - 1] != ':' && dir[dlen - 1] != '/') {
        path[i++] = '/';
    }
    for (j = 0; j < nlen; j++) {
        path[i++] = name[j];
    }
    path[i] = '\0';
    return path;
}

static BOOL
atls_ca_file_exists(STRPTR path)
{
    BPTR lock;

    if (path == NULL || path[0] == '\0') {
        return FALSE;
    }
    lock = Lock(path, ACCESS_READ);
    if (lock == 0) {
        return FALSE;
    }
    UnLock(lock);
    return TRUE;
}

static STRPTR
atls_ca_scan_dir(VOID)
{
    BPTR lock;
    struct FileInfoBlock *fib;
    STRPTR found;
    ULONG i;

    found = NULL;
    fib = (struct FileInfoBlock *)AllocVec(sizeof(*fib), MEMF_CLEAR);
    if (fib == NULL) {
        return NULL;
    }
    lock = Lock((STRPTR)ATLS_DEFAULT_CA_DIR, ACCESS_READ);
    if (lock == 0) {
        FreeVec(fib);
        return NULL;
    }
    if (Examine(lock, fib)) {
        /* Prefer known bundle names if present in the directory listing. */
        for (i = 0; atls_ca_preferred[i] != NULL && found == NULL; i++) {
            BPTR probe;
            STRPTR path;

            path = atls_ca_join(ATLS_DEFAULT_CA_DIR, atls_ca_preferred[i]);
            if (path == NULL) {
                continue;
            }
            probe = Lock(path, ACCESS_READ);
            if (probe != 0) {
                UnLock(probe);
                found = path;
            } else {
                FreeVec(path);
            }
        }
        while (found == NULL && ExNext(lock, fib)) {
            if (fib->fib_DirEntryType < 0 &&
                atls_ca_is_cert_file(fib->fib_FileName)) {
                found = atls_ca_join(ATLS_DEFAULT_CA_DIR, fib->fib_FileName);
            }
        }
    }
    UnLock(lock);
    FreeVec(fib);
    return found;
}

/*
 * Resolve once per library base.  Caller holds no lock; we take GlobalSema
 * so concurrent verify setups share one scan result.
 */
STRPTR
atls_default_ca_path(struct AmiTlsBase *base)
{
    STRPTR path;
    ULONG i;

    if (base == NULL) {
        return NULL;
    }
    ObtainSemaphore(&base->atb_GlobalSema);
    if (base->atb_DefaultCaTried) {
        path = base->atb_DefaultCaPath;
        ReleaseSemaphore(&base->atb_GlobalSema);
        return path;
    }
    base->atb_DefaultCaTried = TRUE;

    /* Fast path: Lock preferred names without scanning. */
    for (i = 0; atls_ca_preferred[i] != NULL; i++) {
        path = atls_ca_join(ATLS_DEFAULT_CA_DIR, atls_ca_preferred[i]);
        if (path == NULL) {
            continue;
        }
        if (atls_ca_file_exists(path)) {
            base->atb_DefaultCaPath = path;
            ReleaseSemaphore(&base->atb_GlobalSema);
            return path;
        }
        FreeVec(path);
    }

    path = atls_ca_scan_dir();
    base->atb_DefaultCaPath = path;
    ReleaseSemaphore(&base->atb_GlobalSema);
    return path;
}

VOID
atls_default_ca_clear(struct AmiTlsBase *base)
{
    if (base == NULL) {
        return;
    }
    atls_free_str(base->atb_DefaultCaPath);
    base->atb_DefaultCaPath = NULL;
    base->atb_DefaultCaTried = FALSE;
}
