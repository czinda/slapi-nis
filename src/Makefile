CFLAGS = -g3 -Wall -fPIC $(shell pkg-config --cflags nspr nss)

plugin.so: plugin.c
	$(CC) $(CFLAGS) -shared -o $@ $^
