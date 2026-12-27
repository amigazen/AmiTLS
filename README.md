# amitls.library

This is **AmiTLS**, an Amiga TLS client shared library for Amiga.  
It wraps [BearSSL](https://www.bearssl.org/) behind a compact, Amiga-native C API so
applications can speak TLS over caller-owned TCP sockets — without linking
OpenSSL or AmiSSL, and without exposing BearSSL structures to callers.

Primary consumer today: **amihttp.library**.  Any program that already uses 
`bsdsocket.library` for TCP can add TLS with a few library calls. Programs using 
amihttp.library will automatically inherit HTTPS support from amitls.library

## [amigazen project](http://www.amigazen.com)

*A web, suddenly*

*Forty years meditation*

*Minds awaken, free*

**amigazen project** is using modern software development tools and methods to update and rerelease classic Amiga open source software. Projects include a new AWeb, a new Amiga Python 2, and the ToolKit project — a universal SDK for Amiga development. All *amigazen project* releases are guaranteed to build against the ToolKit standard so that anyone can download and begin contributing straightaway without having to tailor the toolchain for their own setup.

AmiTLS is an original work of the amigazen project. amigazen project copyrighted code here in this project available under the MIT License or the BSD 2-Clause License, at your option (see [LICENSE.md](LICENSE.md)). BearSSL third-party code is under the MIT License in `Source/lib_source/third_party/bearssl/`.

The amigazen project philosophy is based on openness:

*Open* to anyone and everyone — *Open* source and free for all — *Open* your mind and create!

PRs for all projects are gratefully received at [GitHub](https://github.com/amigazen/). While the focus now is on classic 68k software, it is intended that all amigazen project releases can be ported to other Amiga-like systems including AROS and MorphOS where feasible.

## About amitls.library

amitls.library is a **standalone TLS client** for AmigaOS 3.2 and 4.1.  It performs
TLS 1.2 handshakes and encrypted record I/O on TCP file descriptors you already
opened with `bsdsocket.library`.  It does **not** perform DNS lookup, TCP
`connect()`, or `CloseSocket()` — those remain caller responsibilities.

Bootstrap is deliberately minimal:

```c
TlsBase = OpenLibrary("amitls.library", 0L);
SocketBase = OpenLibrary("bsdsocket.library", 4);
TlsTaskAttach(SocketBase, (APTR)&errno);
```

`dos.library` and `utility.library` open inside `OpenLibrary("amitls.library")`.
`bsdsocket.library` is **caller-owned** and must be passed to `TlsTaskAttach()`
before any connection I/O.

## Why a separate TLS library?

Classic Amiga HTTPS stacks historically depended on **AmiSSL** (OpenSSL port) —
powerful, but large and tied to OpenSSL release cycles.  For a lightweight HTTP
client, browser fetch path, or embedded tool, that footprint is often more than
required.

| Goal | How AmiTLS addresses it |
|------|-------------------------|
| **Small footprint** | BearSSL client profile; no OpenSSL runtime |
| **Amiga-native API** | Opaque handles, TagItem configuration, SFD/LVO stability |
| **Reuse** | One TLS implementation for amihttp, CLI tools, and custom protocols |
| **Separation of concerns** | TLS record layer in the library; TCP, HTTP, UI elsewhere |
| **Testability** | `ATlsTest` smoke test harness exercises the API without a browser |

## Relationship to amihttp.library

Build amihttp with the AmiTLS backend (`smake -f smakefile.amitls` in
`amihttp/Source/lib_source/`).  amihttp then:

- Calls `TlsTaskAttach()` / `TlsTaskDetach()` per task (ref-counted)
- Creates per-connection `TlsContext` with `ATSA_CA_BUNDLE_PATH`
- Attaches the pooled TCP socket with `TlsAttachSocketA()`
- Drives handshake via `TlsWrite()` (deferred model) or `TlsHandshake()`
- Maps `ERROR_TLS_*` to `ERROR_HTTP_*` for callers

Configure the CA bundle once at process level:

```c
HttpBaseTags(
    HTBT_CA_BUNDLE_PATH, (ULONG)"cacert.pem",
    HTSA_CA_BUNDLE_PATH, (ULONG)"cacert.pem",  /* amihttp session mirror */
    TAG_DONE);
```

amitls has **no implicit default CA path** — the application must set
`ATBT_CA_BUNDLE_PATH` or `ATSA_CA_BUNDLE_PATH` before `ATSSL_VERIFY_PEER`
handshakes succeed. This may change in future - what do you think the default bundle location should be? 

## API tiers

Public LVOs follow Amiga shared-library conventions: opaque handles, TagItem
configuration, and tiered scope (process → task → connection).

| Tier | Objects / LVOs | Use case |
|------|----------------|----------|
| 0 | `TlsBaseTagsA`, `TlsError`, `TlsGetErrorString` | Process defaults (CA bundle, verify policy, break mask) |
| 1 | `TlsTaskAttach`, `TlsTaskDetach`, `TlsContext` | Per-Exec-task socket/errno binding; persistent TLS settings |
| 2 | `TlsConnection` | **Primary API** — attach TLS to a connected TCP socket, read/write app data |
| 3 | `TlsLoadCABundle`, `TlsClearTrustedCerts` | Trust store path configuration (`TlsAddTrustedCert` reserved) |

### Typical Tier 2 flow

```c
struct TagItem basetags[] = {
    { ATBT_CA_BUNDLE_PATH, (ULONG)"cacert.pem" },
    { TAG_DONE, 0 }
};

TlsBase = OpenLibrary(AMITLSNAME, AMITLSVERSION);
SocketBase = OpenLibrary("bsdsocket.library", 4);
TlsTaskAttach(SocketBase, (APTR)&errno);
TlsBaseTagsA(basetags);

ctx = NewTlsContextA(NULL);
conn = NewTlsConnection(ctx);
/* sock = socket() + connect(host, 443) in your code */
TlsAttachSocket(conn, sock, (STRPTR)"www.example.com",
    ATTA_SSL_VERIFY, ATSSL_VERIFY_PEER,
    TAG_DONE);

TlsWrite(conn, (APTR)request, (ULONG)strlen(request));  /* handshake + send */
while ((n = TlsRead(conn, buf, sizeof(buf), 30)) > 0) {
    /* process buf[0..n-1] */
}

TlsShutdown(conn);
CloseSocket(sock);
DisposeTlsConnection(conn);
DisposeTlsContext(ctx);
TlsTaskDetach();
CloseLibrary(SocketBase);
CloseLibrary(TlsBase);
```

### Deferred handshake (ABI v1.1, revision 2+)

```c
TlsAttachSocketA(conn, sock, hostname, NULL);
rc = TlsHandshake(conn, 30);
if (rc == ERROR_TLS_WANT_READ || rc == ERROR_TLS_WANT_WRITE) {
    /* WaitSelect on sock, then retry TlsHandshake */
}
TlsWrite(conn, request, request_len);
```

### Non-blocking / layered I/O (amihttp async)

```c
TlsAttachSocket(conn, sock, hostname,
    ATTA_NON_BLOCKING, TRUE,
    ATTA_EXTERNAL_WAIT, TRUE,
    TAG_DONE);
/* TlsHandshake / TlsRead return WANT_* ; caller WaitSelects, then retries */
```

## TLS and trust features

### Protocol support

| Feature | Support | Notes |
|---------|---------|-------|
| TLS client | ✅ Full | TLS 1.2 only (`BR_TLS12`) |
| Cipher suites | ✅ Partial | ECDHE-ECDSA-CHACHA20, ECDHE-ECDSA-AES128-GCM, ECDHE-RSA-AES128-GCM |
| TLS 1.3 | ❌ | Not in BearSSL client profile used |
| SNI | ✅ Full | Hostname passed to `TlsAttachSocketA()` / `br_ssl_client_reset()` |
| ALPN | ❌ | Tag reserved (`ATSA_ALPN`) |
| Server role | ❌ | Client only |
| DNS / TCP connect | ❌ | Caller-owned (by design) |

### Certificate verification

| Feature | Support | Notes |
|---------|---------|-------|
| PEM CA bundle | ✅ Full | `ATBT`/`ATSA` path, `TlsLoadCABundle()`, or default `Assets:Certs/` |
| Chain verify | ✅ Full | Lazy-loaded shared trust cache per process |
| Validation time | ✅ Full | Amiga `DateStamp()` (engine epoch mapping) |
| Peer cert fields | ✅ Full | `TlsGetPeerCert()` → `TlsPeerCertFree()` |
| Cert inspector (v2) | ✅ Full (Mbed TLS) | `TlsGetPeerCertInfo` / chain / `TlsGetSessionInfo` |
| Verify detail | ✅ Full | `TlsGetCertVerifyDetail()` after `ERROR_TLS_VERIFY` |
| Hostname pin (strict CN/SAN) | ⚠️ Partial | BearSSL minimal SAN/CN matching; see Autodoc |
| CRL / OCSP | ❌ | Not supported by BearSSL minimal |
| `TlsAddTrustedCert()` | ❌ | Returns `ERROR_TLS_NOT_IMPLEMENTED`; use PEM bundle |
| Custom cert hook | ❌ | `ATSA_CERT_HOOK` stored; dispatch reserved for v2 |

### I/O and concurrency

| Feature | Support | Notes |
|---------|---------|-------|
| Blocking read/write | ✅ Full | Default; internal `WaitSelect` when timeout > 0 |
| Non-blocking (`ATTA_NON_BLOCKING`) | ✅ Full | `ERROR_TLS_WANT_READ` / `WANT_WRITE`; retry after `WaitSelect` |
| External wait (`ATTA_EXTERNAL_WAIT`) | ✅ Full | Caller-owned `WaitSelect` before `TlsRead`/`TlsHandshake` retry |
| Multi-connection per task | ✅ Full | Each `TlsConnection` snapshots SocketBase/errno at attach |
| `TlsTaskAttach` refcount | ✅ Full | Nested attach/detach pairs supported |
| `TlsPending()` | ✅ Full | Decrypted bytes available without blocking read |

### Error model

| Scope | Function | Use |
|-------|----------|-----|
| Bootstrap / attach | `TlsError()` | Task attach, context alloc, trust path, attach failures |
| Connection I/O | `TlsGetLastError(conn)` | Authoritative for `TlsRead`/`TlsWrite`/`TlsHandshake`/`TlsShutdown` |
| Human string | `TlsGetErrorString(code)` | Static English description |

Success from `TlsRead`/`TlsWrite` is a **positive byte count** below `8800`.
Failures return `ERROR_TLS_*` (`8800`..`8816`) as the function result.

## CA bundle placement

amitls does not ship or search for a default bundle.  **`ATSSL_VERIFY_PEER`
requires a PEM CA bundle on disk** — without it, handshakes fail with
`ERROR_TLS_VERIFY` or trust-store errors at attach time.

Download the current Mozilla-derived bundle from curl’s CA extract page:

- **Documentation:** [curl.se/docs/caextract.html](https://curl.se/docs/caextract.html)
- **Direct download:** [curl.se/ca/cacert.pem](https://curl.se/ca/cacert.pem)

Include it in your application release, for example:

```
PROGDIR:cacert.pem
```

Point amitls (and amihttp) at that path via `ATBT_CA_BUNDLE_PATH` /
`ATSA_CA_BUNDLE_PATH` before verified HTTPS.

Refresh the bundle periodically — new public CAs (e.g. Sectigo R46) must be
present for modern sites.  The PEM file contains CA signatures only; browser
name constraints from Firefox are **not** included .

## Build

From `Source/lib_source/` on Amiga:

```
cd Source/lib_source
smake bearssl
smake
smake install
smake headers
```
N.B. the bearssl target requires at least 70MB to build, and will take several hours on a stock Amiga

Targets:

| Target | Action |
|--------|--------|
| `smake` | Build `amitls.library` (wrapper + vendored BearSSL objects) |
| `smake bearssl` | Rebuild BearSSL `.o` only (`smakefile.bearssl`) |
| `smake install` | Copy to `LIBS:amitls.library` and flush |
| `smake headers` | Install SDK headers to `SDK:Include_H/` |
| `smake rebuild` | Clean wrapper + relink |
| `smake rebuild-all` | Clean BearSSL + wrapper + full rebuild |

Building AmiTLS requires a compile that supports 64bit types and math operators, 
therefore the VBCC compiler is used rather than SAS/C.

Example smoke harness:

```
cd SDK/Examples
smake
ATlsTest
ATlsTest -verify -ca cacert.pem https://www.google.com
ATlsTest -bench-only -verify -ca cacert.pem www.google.com   # ElapsedTime benchmarks
```

### Alternative build: AC + Mbed TLS

`Source/lib_source/makefile.ac` builds the same `amitls.library` (same
LVOs, tags and error codes) with the AC compiler and
[Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 4 as the TLS engine
instead of VBCC and BearSSL.  It needs GNU make but no Python on the Amiga.

```
cd Source/lib_source
make -f makefile.ac                # 68020+ build -> obj-ac68020/amitls.library
make -f makefile.ac CPU=68000      # 68000 build  -> obj-ac68000/amitls.library
```

Assign `AC:` to the AC distribution (`AC:C` holds AC, A68k and ALink, and
`AC:lib/ac.lib` supplies the compiler helpers).  The NDK headers come from
`INCLUDE:` and the Roadshow headers from `NETINCLUDE:`; `LIB:amiga.lib` must
be available.  The output goes to `obj-ac<CPU>/`, so it never overwrites the
VBCC build's `amitls.library`.  Override `ACLIB=` if `ac.lib` is not at
`AC:lib/ac.lib`.

A cross build from macOS or Linux uses the host AC and tools from
`github/TCC/src/ac` (`make mac host-tools` there first):

```
make -f makefile.ac HOST=1 [CPU=68000] [ACDIR=...] [NDK=...]
```

| Path | Contents |
|------|----------|
| `third_party/mbedtls/` | Vendored Mbed TLS and TF-PSA-Crypto sources (versions in `VERSION`) |
| `mbedtls_port/config-amitls.h`, `crypto-config-amitls.h` | The Mbed TLS configuration (TLS 1.2 + 1.3 client) |
| `mbedtls_port/mbedtls_sources.mk` | The Mbed TLS source list (generated) |
| `mbedtls_port/atls_mbedtls*.c`, `atls_stack.s` | Engine, trust store, AmigaOS platform glue, string/format functions, StackSwap trampoline |
| `mbedtls_port/atls_bignum.i`, `atls_bn68000.s`, `atls_bn68020.s` | 680x0 code for the bignum limb loops and the P-256 reduction (see below) |
| `mbedtls_port/vendor_mbedtls.py` | Re-vendors Mbed TLS on a host: `make -f makefile.ac HOST=1 vendor MBEDTLS=<checkout>` |

How it differs from the BearSSL build:

| Feature | AC + Mbed TLS |
|---------|---------------|
| Protocols | TLS 1.2 and TLS 1.3 |
| Cipher suites | TLS 1.3: CHACHA20-POLY1305, AES-GCM; TLS 1.2: ECDHE-ECDSA / ECDHE-RSA with CHACHA20-POLY1305 or AES-GCM |
| Key exchange | ECDHE on X25519, P-256 and P-384; ECDSA and RSA (PKCS#1 v1.5 and PSS) certificates |
| ALPN | `ATSA_ALPN` as a comma-separated list, e.g. `"h2,http/1.1"` |
| `TlsGetCertVerifyDetail()` | After `ERROR_TLS_VERIFY`: Mbed TLS X.509 verify flags (`MBEDTLS_X509_BADCERT_*`); otherwise the last Mbed TLS error code |
| Blocking timeout | 10 seconds when the connection sets none |
| Break signals | The library break mask ends a blocking wait with `ERROR_TLS_ABORTED` |
| Stack | Mbed TLS runs on a 32 KB per-connection stack (exec `StackSwap`), whatever the caller's stack size |
| Concurrency | Calls into Mbed TLS take one library-wide semaphore; socket waits happen outside it |
| Randomness | Seeded from timer.device EClock jitter mixed with system state |
| Big-number arithmetic | Hand-written 680x0 code (`mbedtls_port/atls_bignum.i`) |

The build defines `ATLS_ASM_BIGNUM`, which leaves out the C versions of
the Mbed TLS bignum limb loops (`mbedtls_mpi_core_add`, `_sub`, `_add_if`,
`_lt_ct`, `_cond_assign`, `_cond_swap`, `_mla`) and of the P-256 reduction
(`mbedtls_ecp_mod_p256_raw`); `vendor_mbedtls.py` puts the `#if` round them
when it vendors.  The carries run through the X flag (`addx` / `subx`) and,
as in the C, no branch or address depends on secret data.  The multiply is
`mulu.l` on the 68020 and up and `mulu.w` on the 68000 and 68010, whose
timing varies with the operand on that CPU, as the C build's multiply
helper's does.  A TLS handshake takes 1.75-1.9x fewer CPU cycles than with
the C versions on the 68020, and 2.4x fewer on the 68000.

The AC tree tests the configuration on a 680x0 emulator: Mbed TLS self-tests
(`scripts/mbedtls_selftest.py --config amitlsst`) and real TLS 1.2 / 1.3
handshakes against `openssl s_server` (`scripts/mbedtls_tls_test.py`), on 68000
and 68020.

### Alternative build: WARP (Mbed TLS as WebAssembly)

`Source/lib_source/wasm_port/` builds the same `amitls.library` with Mbed TLS
compiled to WebAssembly and run by `warp.library` version 50, which must be
in `LIBS:`; without it `OpenLibrary("amitls.library")` fails.  Protocols,
cipher suites, ALPN, timeouts and error details are those of the AC + Mbed TLS
build.  There is no BearSSL version.

The kernel is built on Linux with clang and `wasm-ld`, with
[WARP](https://github.com/amigazen/Warp) checked out beside AmiTLS:

```
cd Source/lib_source/wasm_port
make -f Makefile.host              # or WARP=<WARP>/Source
```

Then on the Amiga, in the same directory with `amitls.wasm` in it, SAS/C and
`vasmm68k_mot` build the library:

```
smake
smake install
```

| Path | Contents |
|------|----------|
| `atls_kernel.c`, `atls_krt.c`, `shim/`, `inc/` | The kernel, its runtime, and the C headers Mbed TLS needs |
| `atls_kabi.h` | The calls between the two halves |
| `atls_wasm.c`, `atls_wasm_trust.c`, `atls_wasm_entropy.c` | The 68k half: sockets and waiting, CA bundle files, random seed |

What differs from the AC + Mbed TLS build:

| Feature | WARP |
|---------|------|
| Concurrency | One Wasm context per connection, no library-wide lock; other tasks keep running during a handshake |
| Memory | Each connection's context holds its own parsed CA bundle.  Up to two idle contexts are kept for later connections until the last program closes the library |
| Speed | Depends on the `warp.library` engine, which may be an interpreter.  Compare builds with `ATlsTest -bench-only` |
| `TlsGetCertVerifyDetail()` | A positive value outside `ERROR_TLS_VERIFY` is a `warp.library` error or trap code |

## Prerequisites / dependencies

Building amitls.library requires:

- AmigaOS 3.2 or 4.1 target
- NDK 3.2 headers in `include:` path
- Roadshow (or equivalent) `bsdsocket.library` headers in `netinclude:` path
- VBCC **and** SAS/C smake + slink (ToolKit standard)

Runtime requirements for applications:

- `amitls.library` in `LIBS:`
- Caller opens `bsdsocket.library` and passes the base to `TlsTaskAttach()`
- PEM CA bundle path for verified HTTPS (`ATBT_CA_BUNDLE_PATH`)

Install public headers from `SDK/Include_H/` or run `smake headers`.

## Contact

- At GitHub https://github.com/amigazen/amitls/
- On the web at http://www.amigazen.com/ (Amiga browser compatible)
- Or email aweb@amigazen.com

## Acknowledgements

BearSSL is Copyright Thomas Pornin; see `Source/lib_source/third_party/bearssl/LICENSE.txt`.

*Amiga* is a trademark of **Amiga Inc**.
