SUBDIRS = clients
EXTRA_DIST = test*/*.ldif test*/*.sh test*/*txt
if CAN_TEST
check:
	./run-tests.sh $(srcdir)/test*
endif
