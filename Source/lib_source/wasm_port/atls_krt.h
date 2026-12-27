/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_krt.h - freestanding runtime of the amitls Wasm kernel (atls_krt.c)
 */

#ifndef ATLS_KRT_H
#define ATLS_KRT_H

#include "warpkernel.h"

/* The Amiga's clock for time() and mbedtls_ms_time(): seconds since 1970 and
 * milliseconds within the second.  Set on entry to each call that needs it. */
void krt_set_time(wk_u32 secs, wk_u32 ms);

#endif /* ATLS_KRT_H */
