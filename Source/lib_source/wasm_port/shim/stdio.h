/*
 * stdio.h for the freestanding wasm32 build of Mbed TLS.  Only the string
 * formatters exist (mbedtls_port/atls_mbedtls_libc.c): the configuration has
 * no file access, debug output or self-tests.
 */
#ifndef ATLS_SHIM_STDIO_H
#define ATLS_SHIM_STDIO_H

#include <stdarg.h>
#include <stddef.h>

typedef struct AtlsShimFile FILE;

int snprintf(char *buf, size_t cap, const char *fmt, ...);
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);

#endif
