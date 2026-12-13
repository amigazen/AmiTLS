	MACHINE	68020
	SECTION	2,DATA
	CNOP	0,2
_TlsBase:
	DC.l	0
	CNOP	0,2
_SysBase:
	DC.l	0
	CNOP	0,2
_DOSBase:
	DC.l	0
	CNOP	0,2
_InitTab:
	DC.l	452,_FuncTab,_DataTab
	DC.l	_InitLib
	CNOP	0,2
_FuncTab:
	DC.l	_OpenLib,_CloseLib
	DC.l	_ExpungeLib,_ExtFuncLib
	DC.l	_TlsBaseTagsA,_TlsError
	DC.l	_TlsGetErrorString
	DC.l	_TlsTaskAttach,_TlsTaskDetach
	DC.l	_NewTlsContextA
	DC.l	_DisposeTlsContext
	DC.l	_SetTlsContextAttrsA
	DC.l	_NewTlsConnection
	DC.l	_DisposeTlsConnection
	DC.l	_TlsAttachSocketA,_TlsRead
	DC.l	_TlsWrite,_TlsPending
	DC.l	_TlsShutdown,_TlsGetLastError
	DC.l	_TlsGetCertVerifyDetail
	DC.l	_TlsGetPeerCert
	DC.l	_TlsPeerCertFree
	DC.l	_TlsLoadCABundle
	DC.l	_TlsAddTrustedCert
	DC.l	_TlsClearTrustedCerts
	DC.l	_TlsHandshake,-1
	SECTION	1,CODE
_LibStart:
	moveq	#-1,D0
	rts
_OpenLib:
	move.l	A0,_TlsBase
	addq.w	#1,32(A0)
	and.b	#-9,14(A0)
	clr.l	188(A0)
	move.l	A0,D0
	rts
_ExtFuncLib:
	moveq	#0,D0
	rts
_InitLib:
	subq.w	#8,A7
	movem.l	A2/A6,-(A7)
	move.l	A0,8(A7)
	move.l	D0,A2
	move.l	A2,_TlsBase
	move.b	#9,8(A2)
	move.b	#6,14(A2)
	move.w	#1,20(A2)
	move.w	#2,22(A2)
	lea	_ATLS_LibID,A0
	move.l	A0,24(A2)
	move.l	A6,38(A2)
	move.l	8(A7),34(A2)
	clr.l	188(A2)
	moveq.l	#1,D0
	move.l	D0,172(A2)
	clr.l	54(A2)
	move.l	A2,-(A7)
	jsr	_L_OpenLibs
	addq.w	#4,A7
	tst.l	D0
	bne	L34
	pea	58(A2)
	jsr	_NewList
	move.l	A2,D0
	add.l	#72,D0
	move.l	D0,A0
	move.l	_SysBase,A6
	jsr	-558(A6)
	move.l	A2,D0
	add.l	#118,D0
	move.l	D0,A0
	jsr	-558(A6)
	move.l	A2,-(A7)
	jsr	_atls_engine_libinit
	addq.w	#8,A7
	tst.l	D0
	beq	L31
	jsr	_L_CloseLibs
L34
	moveq	#0,D0
	bra	L30
L31
	move.l	A2,D0
L30
	movem.l	(A7)+,A2/A6
	addq.w	#8,A7
	rts
_CloseLib:
	move.l	A6,-(A7)
	subq.w	#1,32(A6)
	move.w	32(A6),D0
	bne	L36
	move.b	14(A6),D0
	and.b	#8,D0
	beq	L38
	move.l	A6,-(A7)
	movem.l	A2-A6,-(A7)
	move.l	20(A7),A6
	jsr	_ExpungeLib
	movem.l	(A7)+,A2-A6
	addq.w	#4,A7
	bra	L40
L38
L36
	moveq	#0,D0
L40
	move.l	(A7)+,A6
	rts
_ExpungeLib:
	movem.l	D2/A6,-(A7)
	move.w	32(A6),D0
	bne	L45
	move.l	A6,A0
	jsr	@atls_expunge_blocked
	tst.l	D0
	beq	L43
L45
	or.b	#8,14(A6)
	moveq	#0,D0
	bra	L46
L43
	move.l	34(A6),D2
	jsr	_L_CloseLibs
	move.l	A6,-(A7)
	move.l	A6,A1
	move.l	_SysBase,A6
	jsr	-252(A6)
	move.l	(A7)+,A6
	moveq	#0,D0
	move.w	16(A6),D0
	moveq	#0,D1
	move.w	18(A6),D1
	add.l	D1,D0
	move.l	D0,-(A7)
	move.l	A6,D0
	moveq	#0,D1
	move.w	16(A6),D1
	sub.l	D1,D0
	move.l	D0,-(A7)
	movem.l	A2-A6,-(A7)
	move.l	20(A7),A1
	move.l	24(A7),D0
	move.l	_SysBase,A6
	jsr	-210(A6)
	movem.l	(A7)+,A2-A6
	addq.w	#8,A7
	clr.l	_TlsBase
	move.l	D2,D0
L46
	movem.l	(A7)+,D2/A6
	rts
@atls_expunge_blocked:
	movem.l	D2-D3/A2/A6,-(A7)
	move.l	A0,A2
	move.l	A2,D0
	add.l	#118,D0
	move.l	D0,A0
	move.l	_SysBase,A6
	jsr	-576(A6)
	tst.l	D0
	beq	L23
	move.l	448(A2),D0
	sne	D0
	extb.l	D0
	neg.l	D0
	move.w	D0,D3
	bne	L12
	bra	L14
L15
	move.l	D2,A1
	moveq	#30,D0
	move.l	_SysBase,A6
	jsr	-210(A6)
L14
	move.l	A2,D0
	add.l	#58,D0
	move.l	D0,A0
	jsr	-258(A6)
	move.l	D0,D2
	bne	L15
L12
	move.l	A2,D0
	add.l	#118,D0
	move.l	D0,A0
	jsr	-570(A6)
	tst.w	D3
	bne	L23
	move.l	A2,D0
	add.l	#72,D0
	move.l	D0,A0
	jsr	-576(A6)
	tst.l	D0
	bne	L19
L23
	moveq	#1,D0
	bra	L11
L19
	move.l	A2,D0
	add.l	#72,D0
	move.l	D0,A0
	jsr	-570(A6)
	move.l	A2,-(A7)
	jsr	_atls_engine_busy
	addq.w	#4,A7
L11
	movem.l	(A7)+,D2-D3/A2/A6
	rts
	XREF	_NewList
	XREF	_TlsBaseTagsA
	XREF	_TlsError
	XREF	_TlsGetErrorString
	XREF	_TlsTaskAttach
	XREF	_TlsTaskDetach
	XREF	_NewTlsContextA
	XREF	_DisposeTlsContext
	XREF	_SetTlsContextAttrsA
	XREF	_NewTlsConnection
	XREF	_DisposeTlsConnection
	XREF	_TlsAttachSocketA
	XREF	_TlsRead
	XREF	_TlsWrite
	XREF	_TlsPending
	XREF	_TlsShutdown
	XREF	_TlsGetLastError
	XREF	_TlsGetCertVerifyDetail
	XREF	_TlsGetPeerCert
	XREF	_TlsPeerCertFree
	XREF	_TlsLoadCABundle
	XREF	_TlsAddTrustedCert
	XREF	_TlsClearTrustedCerts
	XREF	_TlsHandshake
	XREF	_atls_engine_libinit
	XREF	_atls_engine_busy
	XREF	_L_OpenLibs
	XREF	_L_CloseLibs
	XREF	_ATLS_LibID
	XREF	_DataTab
	XDEF	_TlsBase
	XDEF	_SysBase
	XDEF	_DOSBase
	XDEF	_LibStart
	XDEF	_InitLib
	XDEF	_OpenLib
	XDEF	_CloseLib
	XDEF	_ExpungeLib
	XDEF	_ExtFuncLib
	XDEF	_FuncTab
	XDEF	_InitTab
	XREF	_InitSemaphore
	XREF	_AttemptSemaphore
	XREF	_RemHead
	XREF	_FreeMem
	XREF	_ReleaseSemaphore
	XREF	_Remove
	END
