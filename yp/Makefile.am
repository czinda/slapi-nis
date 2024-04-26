CLEANFILES =
DIST_SOURCES = yp.x

.PHONY: yp.h

if NIS
CLEANFILES += yp.h yp_xdr.c yp_clnt.c

yp.h: yp.x
	$(RM) -f $@
	$(RPCGEN) -h -o $@ $^
yp_xdr.c: yp.x
	$(RM) -f $@
	$(RPCGEN) -c -i 0 -o $@ $^
yp_clnt.c: yp.x
	$(RM) -f $@
	$(RPCGEN) -l -o $@ $^
endif

all: $(CLEANFILES)
