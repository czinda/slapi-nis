EXTRA_DIST = ypmaplist.py
AM_CFLAGS = @TIRPC_CFLAGS@ @RPC_CFLAGS@
RPCGEN=@RPCGEN@
if CAN_TEST
noinst_PROGRAMS = yp ldifsort
yp_SOURCES = yp.c yp_clnt.c
yp_LDADD = @TIRPC_LIBS@ @RPC_LIBS@
yp_clnt.c: @yp_x_include_dir@/rpcsvc/yp.x
	$(RPCGEN) -l $< > $@
CLEANFILES = yp_clnt.c
endif
