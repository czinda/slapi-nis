CFLAGS = -g3 -Wall -fPIC $(shell pkg-config --cflags nspr)

plugin.so: plugin.c
	$(CC) $(CFLAGS) -shared -o $@ $^
