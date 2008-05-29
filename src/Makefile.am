if GCC
AM_CFLAGS = $(RUNTIME_CFLAGS) -Wall -Wimplicit -Wextra -Wuninitialized
else
AM_CFLAGS = $(RUNTIME_CFLAGS)
endif
AM_LDFLAGS = -module -avoid-version
LIBADD = $(RUNTIME_LIBS) -lnsl -lpthread

plugindir = $(libdir)/dirsrv/plugins

plugin_LTLIBRARIES = nis-plugin.la
nis_plugin_la_SOURCES = \
	backend.c \
	dispatch.c \
	format.c \
	defaults.c \
	map.c \
	nis.c \
	plugin.c \
	portmap.c

noinst_LTLIBRARIES = dummy-nis-plugin.la
dummy_nis_plugin_la_SOURCES = \
	dispatch.c \
	dummymap.c \
	nis.c \
	plugin.c \
	portmap.c
