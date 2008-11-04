#!/bin/sh
tmpfile=`mktemp ${TMP:-/tmp}/ldifXXXXXX`
if test -z "$tmpfile" ; then
	echo error creating temporary file
fi
trap 'rm -f "$tmpfile"' EXIT
for scope in base one sub ; do
	echo \[cn=ng,cn=compat,cn=accounts,dc=example,dc=com:${scope}\]
	search -b cn=ng,cn=compat,cn=accounts,dc=example,dc=com -s $scope > $tmpfile
	grep -i ^result: $tmpfile
	grep -i ^matchedDN: $tmpfile
	$LDIFSORT $tmpfile
	echo ""
done
