; amitls_wasm.s - the TLS kernel, assembled with vasmm68k_mot.
; amitls.wasm is produced by Makefile.host.
;
; The image goes in a code section, not data: the library links with
; SMALLDATA, which merges every data hunk into __MERGED and addresses it
; a4-relative within 64K.  The bytes are only read, and atls_wasm.c
; references them __far (32-bit absolute), so a code hunk is fine.

	section	amitlswasm,code

	xdef	_AtlsWasmImage
	xdef	_AtlsWasmBytes

	cnop	0,4
_AtlsWasmImage:
	incbin	"amitls.wasm"
_AtlsWasmEnd:

	cnop	0,4
_AtlsWasmBytes:
	dc.l	_AtlsWasmEnd-_AtlsWasmImage
