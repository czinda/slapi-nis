AM_CFLAGS = $(RUNTIME_CFLAGS)
AM_LDFLAGS = -module -avoid-version -export-symbols-regex nis_plugin_init
LIBWRAP = @LIBWRAP@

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
	portmap.c \
	wrap.c
nis_plugin_la_LIBADD = $(RUNTIME_LIBS) $(LIBWRAP) -lnsl -lpthread

noinst_LTLIBRARIES = dummy-nis-plugin.la
dummy_nis_plugin_la_SOURCES = \
	dispatch.c \
	dummymap.c \
	nis.c \
	plugin.c \
	portmap.c
dummy_nis_plugin_la_LIBADD = $(RUNTIME_LIBS) -lnsl -lpthread
