#!/bin/sh
export CFLAGS="`rpm --eval '%{optflags}'` -Wall -Wimplicit -Wextra -Wuninitialized -Wno-unused"
libarch=`gcc --print-multi-os-directory`
usrlibarch=`cd /usr/lib/$libarch; /bin/pwd`
libarch=`basename $usrlibarch`
autoreconf -f -i -v
./configure --prefix=/usr --sysconfdir=/etc --libdir=/usr/$libarch --enable-maintainer-mode --with-server=dirsrv --with-users="cn=Users, cn=Accounts" --with-groups="cn=Groups, cn=Accounts" "$@"
