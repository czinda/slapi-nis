CFLAGS = $(shell pkg-config --cflags nspr nss) -g3 -O0 -Wall -Wimplicit -Wextra -Wno-unused -fPIC -D_REENTRANT
LDFLAGS = -lnsl -lpthread

all:: plugin.so portmap

plugin.so: dispatch.c plugin.c portmap.c schema.c stream.c nis.c
	$(CC) $(CFLAGS) -shared -o $@ $^ $(LDFLAGS)
portmap: portmap.c
	$(CC) $(CFLAGS) -o $@ -DPORTMAP_MAIN $^ $(LDFLAGS)

clean:
	$(RM) portmap plugin.so
