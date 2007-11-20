CFLAGS = -g3 -Wall -Wimplicit -Wextra -Wno-unused -fPIC -D_REENTRANT $(shell pkg-config --cflags nspr nss)
LDFLAGS = -lnsl -lpthread

plugin.so: plugin.c
	$(CC) $(CFLAGS) -shared -o $@ $^ $(LDFLAGS)
