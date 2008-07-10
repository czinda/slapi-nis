#!/bin/sh
search -b cn=compat,cn=accounts,dc=example,dc=com dn | grep ^dn: | sort
