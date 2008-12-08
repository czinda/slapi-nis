#!/bin/sh
tmpfile=`mktemp ${TMP:-/tmp}/ldifXXXXXX`
if test -z "$tmpfile" ; then
	echo error creating temporary file
fi
trap 'rm -f "$tmpfile"' EXIT
search -b cn=users2,cn=accounts,dc=example,dc=com "*" memberOf > $tmpfile
$LDIFSORT $tmpfile
search -b cn=groups,cn=accounts,dc=example,dc=com "*" memberOf > $tmpfile
$LDIFSORT $tmpfile
search -b cn=users,cn=compat,cn=accounts,dc=example,dc=com "*" memberOf > $tmpfile
$LDIFSORT $tmpfile
search -b cn=groups,cn=compat,cn=accounts,dc=example,dc=com "*" memberOf > $tmpfile
$LDIFSORT $tmpfile
