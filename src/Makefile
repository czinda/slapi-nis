CFLAGS = $(shell pkg-config --cflags nspr nss) -g3 -O1 -Wall -Wimplicit -Wextra -Wno-unused -Wuninitialized -fPIC -D_REENTRANT
LDFLAGS = -lnsl -lpthread

all:: plugin.so portmap

plugin.so: dispatch.c dummymap.c nis.c plugin.c portmap.c
	$(CC) $(CFLAGS) -shared -o $@ $^ $(LDFLAGS)
portmap: portmap.c
	$(CC) $(CFLAGS) -o $@ -DPORTMAP_MAIN $^ $(LDFLAGS)

clean:
	$(RM) portmap plugin.so
