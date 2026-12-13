/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * libbases.c - Library bases for SAS/C #pragma libcall dispatch.
 */

#include <exec/types.h>
#include <exec/libraries.h>

struct Library *TlsBase;
struct Library *SocketBase;
struct Library *LowLevelBase;
/* Present when ATlsTest is built with ATLS_TEST_USE_AMIHTTP. */
struct Library *HttpBase;

