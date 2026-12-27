/* assert.h for the freestanding wasm32 build of Mbed TLS: always NDEBUG */
#undef assert
#define assert(e) ((void)0)
