/*
 * Stands in for Mbed TLS's include/mbedtls/mbedtls_config.h: makefile.ac
 * puts mbedtls_port/inc ahead of the Mbed TLS include directories, so the
 * amitls configuration is selected without -DMBEDTLS_CONFIG_FILE="..."
 * (quotes are awkward on the AmigaDOS command line).
 */
#include "config-amitls.h"
