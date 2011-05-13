EXTRA_FILES = yp.x
CLEANFILES = yp.h yp_xdr.c yp_clnt.c

all: $(CLEANFILES)

yp.h: yp.x
	$(RPCGEN) -h -o $@ $^
yp_xdr.c: yp.x
	$(RPCGEN) -c -o $@ $^
yp_clnt.c: yp.x
	$(RPCGEN) -l -o $@ $^
