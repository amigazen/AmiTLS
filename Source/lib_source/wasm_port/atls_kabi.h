/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_kabi.h - contract between the 68k half of the WARP amitls.library
 * (atls_wasm.c) and its Wasm kernel (atls_kernel.c)
 *
 * One Wasm context runs one TLS connection.  The kernel owns the whole of
 * Mbed TLS: handshake, certificates, keys, record protection.  The 68k half
 * owns everything that talks to AmigaOS: the socket, the CA bundle file, the
 * clock, the entropy source and all waiting.  They exchange encrypted
 * records through mapped buffers.
 *
 * Exports (every argument is an i32; "buf" arguments are WasmBuffers):
 *
 *   atls_k_init(seed buf, seedlen, secs, ms, info buf)
 *       Stir seed into the random generator and start PSA crypto.  Called
 *       for each connection, also when a context is used again.
 *   atls_k_trust(pem buf, len, info buf)
 *       Replace the trusted CA certificates.  INFO_COUNT is how many parsed.
 *   atls_k_setup(host buf, hostlen, alpn buf, alpnlen, verify, secs, ms,
 *                info buf)
 *       Prepare a client connection.  verify is 0 for none.
 *   atls_k_step(op, in buf, inlen, out buf, outcap, data buf, datalen,
 *               secs, ms, info buf)
 *       Do as much of op as the input allows.
 *   atls_k_peer(text buf, cap, info buf)
 *       Peer certificate as ATLS_K_PEER_FIELDS NUL-terminated strings.
 *   atls_k_reset()
 *       Free the connection.  The CA certificates stay parsed.
 *
 * All but atls_k_reset() return an ATLS_K_* status.
 *
 * This header is compiled by SAS/C and by clang for wasm32: C89, no types.
 */

#ifndef ATLS_KABI_H
#define ATLS_KABI_H

/* ---- Status ------------------------------------------------------------ */

#define ATLS_K_OK           0
#define ATLS_K_WANT_READ    1   /* give the next record in the in buffer */
#define ATLS_K_WANT_WRITE   2   /* the out buffer is full: send it, repeat */
#define ATLS_K_CLOSED       3   /* the peer ended the TLS session */
#define ATLS_K_VERIFY       4   /* certificate refused; DETAIL has the flags */
#define ATLS_K_NOMEM        5
#define ATLS_K_BADHOST      6
#define ATLS_K_FAIL         7   /* DETAIL has the Mbed TLS error code */

/* Never returned by the kernel: atls_wasm.c's codes for a failed RunWasm() */
#define ATLS_K_TRAP         8
#define ATLS_K_BREAK        9

/* ---- atls_k_step operations -------------------------------------------- */

#define ATLS_K_OP_HANDSHAKE 1
#define ATLS_K_OP_READ      2   /* decrypt into the data buffer */
#define ATLS_K_OP_WRITE     3   /* encrypt from the data buffer */

/* ---- Info block (longwords, big-endian) -------------------------------- */

#define ATLS_K_INFO         24  /* bytes */
#define ATLS_KI_DETAIL      0   /* LONG  Mbed TLS error or X.509 flags */
#define ATLS_KI_CONSUMED    4   /* ULONG bytes taken from the in buffer */
#define ATLS_KI_PRODUCED    8   /* ULONG bytes put in the out buffer */
#define ATLS_KI_COUNT       12  /* ULONG application bytes, or certificates */
#define ATLS_KI_PENDING     16  /* ULONG decrypted bytes still in the kernel */
#define ATLS_KI_FLAGS       20  /* ULONG ATLS_KF_* */

#define ATLS_KF_DRAINED     1   /* nothing more to do without a new record */

/* ---- Sizes ------------------------------------------------------------- */

#define ATLS_K_SEED         64  /* bytes of entropy per connection */

/* The largest record a server may send: 5 bytes of header, 16K of text and
 * the 2K of expansion TLS 1.2 allows. */
#define ATLS_K_HDR          5
#define ATLS_K_IN           18440

/* Out buffer: two full records of MBEDTLS_SSL_OUT_CONTENT_LEN (4096) with
 * their header, nonce, tag and padding.  The kernel starts a record only
 * while ATLS_K_OUT_ROOM bytes are free, so a record never splits. */
#define ATLS_K_OUT_ROOM     4352
#define ATLS_K_OUT          8704

#define ATLS_K_HOST_MAX     255
#define ATLS_K_ALPN_MAX     255

/* atls_k_peer: subject, issuer, common name, not before, not after, serial.
 * An absent field is an empty string. */
#define ATLS_K_PEER         1024
#define ATLS_K_PEER_FIELDS  6

/* The most application data one atls_k_step() can encrypt: the two records
 * that fit the out buffer. */
#define ATLS_K_WRITE_MAX    8192

#endif /* ATLS_KABI_H */
