AC_INIT(slapi-nis,0.0)
AM_INIT_AUTOMAKE(foreign)
AC_PROG_LIBTOOL
AC_CHECK_HEADERS(dirsrv/slapi-plugin.h slapi-plugin.h)
PKG_CHECK_MODULES(RUNTIME,nss nspr)
AM_CONDITIONAL(GCC,[test x$GCC = xyes])
AC_CONFIG_HEADER(config.h)
AC_OUTPUT(Makefile src/Makefile plugin.ldif)
