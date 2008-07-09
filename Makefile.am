EXTRA_DIST = COPYING STATUS slapi-nis.spec doc/*.txt doc/migrate-nis.sh doc/*.ldif.in doc/index*.ldif
SUBDIRS = src tests

VERSION=@PACKAGE_VERSION@
RELEASE=0
GITTAG=slapi-nis-$(VERSION)
distdir=slapi-nis-$(VERSION)

tag:
	git tag $(GITTAG)

force-tag:
	git tag -f $(GITTAG)

ORIGIN=$(shell git config remote.origin.url 2> /dev/null || /bin/pwd)
ARCHIVEOUTDIR=$(shell cd $(top_srcdir) && pwd)

local-archive:
	$(MAKE) archive ORIGIN=$(ARCHIVEOUTDIR)

archive:
	repo=`pwd`; \
	tmpdir=`mktemp -d /tmp/make_archive_XXXXXX`; \
	if test -d "$$tmpdir" ; then \
		git clone $(ORIGIN) $$tmpdir/slapi-nis;\
		cd $$tmpdir/slapi-nis;\
		git checkout $(GITTAG);\
		./autogen.sh;\
		make dist;\
		cp -v $(distdir).tar.gz $(ARCHIVEOUTDIR)/;\
		rm -fr $$tmpdir;\
	fi
