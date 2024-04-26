AM_CFLAGS = $(LDAP_CFLAGS) $(RUNTIME_CFLAGS) $(TIRPC_CFLAGS) $(RPC_CFLAGS)
AM_LDFLAGS = -module -avoid-version -export-symbols-regex '.*_plugin_init'
LIBPTHREAD = @LIBPTHREAD@
LIBWRAP = @LIBWRAP@
CONFIGURED_LINK_FLAGS = @CONFIGURED_LINK_FLAGS@

plugindir = $(libdir)/dirsrv/plugins

plugin_LTLIBRARIES =
if NIS
plugin_LTLIBRARIES += nisserver-plugin.la
else
endif
if SCHEMA
plugin_LTLIBRARIES += schemacompat-plugin.la
endif

if NIS
sbin_PROGRAMS = nisserver-plugin-defs
nisserver_plugin_defs_CFLAGS = $(AM_CFLAGS) -DDEFS_NIS_MAIN
nisserver_plugin_defs_SOURCES = defs-nis.c

man_MANS = nisserver-plugin-defs.1

noinst_PROGRAMS = portmap
portmap_CFLAGS = $(AM_CFLAGS) -DPORTMAP_MAIN
portmap_SOURCES = portmap.c
portmap_LDFLAGS = $(LDAP_LIBS) $(RUNTIME_LIBS) $(TIRPC_LIBS) $(LIBWRAP) $(RPC_LIBS) $(LIBPTHREAD)

nisserver_plugin_la_SOURCES = \
	back-nis.c \
	backend.h \
	back-shr.c \
	back-shr.h \
	defs-nis.c \
	defs-nis.h \
	disp-nis.c \
	disp-nis.h \
	format.c \
	format.h \
	map.c \
	map.h \
	nis.c \
	nis.h \
	plug-nis.c \
	plugin.h \
	portmap.c \
	portmap.h \
	wrap.c \
	wrap.h
nisserver_plugin_la_LIBADD = $(LDAP_LIBS) $(RUNTIME_LIBS) $(TIRPC_LIBS) $(LIBWRAP) $(RPC_LIBS) $(LIBPTHREAD) $(CONFIGURED_LINK_FLAGS)
endif

schemacompat_plugin_la_CFLAGS = $(AM_CFLAGS)
schemacompat_plugin_la_SOURCES = \
	back-sch.c \
	back-sch.h \
	backend.h \
	back-shr.c \
	back-shr.h \
	format.c \
	format.h \
	map.c \
	map.h \
	plug-sch.c \
	plugin.h \
	wrap.c \
	wrap.h
schemacompat_plugin_la_LIBADD = $(LDAP_LIBS) $(RUNTIME_LIBS) $(LIBPTHREAD) $(CONFIGURED_LINK_FLAGS)

if USE_NSSWITCH
schemacompat_plugin_la_CFLAGS += $(SSS_NSS_IDMAP_CFLAGS)
schemacompat_plugin_la_SOURCES += back-sch-nss.c back-sch-nss.h
schemacompat_plugin_la_LIBADD += $(SSS_NSS_IDMAP_LIBS)
# We have two backends for nss operations:
# (1) directly loading nss_sss.so.2
# (2) using timeout-enabled API from libsss_nss_idmap
# We prefer (2) if available
if USE_SSS_NSS_TIMEOUT
schemacompat_plugin_la_SOURCES += back-sch-sss_idmap.c
else
schemacompat_plugin_la_SOURCES += back-sch-nss_sss.c
endif
endif

if USE_PAM
schemacompat_plugin_la_CFLAGS += $(PAM_CFLAGS)
schemacompat_plugin_la_SOURCES += back-sch-pam.c
schemacompat_plugin_la_LIBADD += $(PAM_LIBS)
endif

if USE_IPA_IDVIEWS
schemacompat_plugin_la_SOURCES += back-sch-idview.c
endif

if NIS
noinst_LTLIBRARIES = dummy-nis-plugin.la
dummy_nis_plugin_la_SOURCES = \
	disp-nis.c \
	disp-nis.h \
	dummymap.c \
	map.h \
	nis.c \
	nis.h \
	plug-nis.c \
	plugin.h \
	portmap.c \
	portmap.h
dummy_nis_plugin_la_LIBADD = $(LDAP_LIBS) $(RUNTIME_LIBS) -lnsl -lpthread
endif
