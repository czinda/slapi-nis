CFLAGS = -g3 -Wall -fPIC -D_REENTRANT $(shell pkg-config --cflags nspr nss)
LDFLAGS = -lpthread

plugin.so: plugin.c
	$(CC) $(CFLAGS) -shared -o $@ $^ $(LDFLAGS)
