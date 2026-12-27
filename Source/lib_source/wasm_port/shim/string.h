/* string.h for the freestanding wasm32 build of Mbed TLS */
#ifndef ATLS_SHIM_STRING_H
#define ATLS_SHIM_STRING_H

#include <stddef.h>

/* warp.library imports */
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);

/* mbedtls_port/atls_mbedtls_libc.c */
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
char *strchr(const char *s, int c);
char *strstr(const char *h, const char *n);

#endif
