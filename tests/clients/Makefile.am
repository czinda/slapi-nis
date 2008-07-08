RPCGEN=@RPCGEN@
if CAN_TEST
noinst_PROGRAMS = yp
yp_SOURCES = yp.c yp_clnt.c
yp_LDADD = -lnsl
yp_clnt.c: $(includedir)/rpcsvc/yp.x
	$(RPCGEN) -l $< > $@
CLEANFILES = yp_clnt.c
endif
