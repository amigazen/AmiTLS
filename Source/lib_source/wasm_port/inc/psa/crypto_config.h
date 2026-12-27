/*
 * Stands in for TF-PSA-Crypto's include/psa/crypto_config.h in the Wasm
 * build: the AC build's configuration plus what only the kernel needs.
 * Makefile.host puts wasm_port/inc ahead of mbedtls_port/inc.
 */
#include "crypto-config-amitls.h"

/* atls_krt.c: no memset pointer in the function table */
#define MBEDTLS_PLATFORM_ZEROIZE_ALT
