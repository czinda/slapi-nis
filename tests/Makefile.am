SUBDIRS = clients

noinst_PROGRAMS = wrappers.so
wrappers_so_SOURCES = wrap-nsswitch.c wrap-pam.c
wrappers_so_CFLAGS = $(AM_CFLAGS) -fPIC
wrappers_so_LDADD = -ldl
wrappers_so_LDFLAGS = -shared
wrappers_so_LINK = $(CCLD) $(AM_CFLAGS) $(CFLAGS) $(wrappers_so_LDFLAGS) $(LDFLAGS) -o $@

EXTRA_DIST = run-tests.sh test*/*.ldif test*/*.sh test*/*.txt *.supp \
	config/slapd-collations.conf config/userRoot.ldif config/schema \
	test36-schema-nsswitch/wrap_passwd.in
if CAN_TEST
check:
	@true
if NIS
	builddir=$(abs_builddir) \
	$(srcdir)/run-tests.sh $(srcdir)/test*-nis-*
endif
if SCHEMA
	builddir=$(abs_builddir) \
	$(srcdir)/run-tests.sh $(srcdir)/test*-schema-*
endif
endif
