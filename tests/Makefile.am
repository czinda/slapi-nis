SUBDIRS = clients
EXTRA_DIST = run-tests.sh test*/*.ldif test*/*.sh test*/*txt config/slapd-collations.conf config/userRoot.ldif config/schema
if CAN_TEST
check:
	@true
if NIS
	./run-tests.sh $(srcdir)/test*-nis-*
endif
if SCHEMA
	./run-tests.sh $(srcdir)/test*-schema-*
endif
endif
