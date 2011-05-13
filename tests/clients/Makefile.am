EXTRA_DIST = ypmaplist.py
AM_CFLAGS = @TIRPC_CFLAGS@ @RPC_CFLAGS@ -I../../yp
if CAN_TEST
noinst_PROGRAMS = yp ldifsort
yp_SOURCES = yp.c ../../yp/yp_clnt.c ../../yp/yp_xdr.c
yp_LDADD = @TIRPC_LIBS@ @RPC_LIBS@
endif
