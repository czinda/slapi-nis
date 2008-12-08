#!/bin/sh
modify << EOF
dn: cn=group2b,cn=groups,cn=accounts,dc=example,dc=com
changetype: modify
add: member
member: uid=user2b,cn=users2,cn=accounts,dc=example,dc=com
-

EOF
