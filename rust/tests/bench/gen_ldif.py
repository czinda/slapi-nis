#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Generate LDIF files for the schema-compat benchmark.

Outputs four files into --out-dir:
  base.ldif         tree skeleton (domain + containers)
  users.ldif        posixAccount entries
  groups.ldif       posixGroup + groupOfNames entries with random member: links
  compat-config.ldif  schema-compat set configuration entries (loaded via ldapadd)

Usage:
  gen_ldif.py --users N --groups N --members N \
              --base-dn DN --out-dir DIR
"""

import argparse
import os
import random
import sys


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def fmt_user_dn(i: int, base_dn: str) -> str:
    return f"uid=benchuser{i:04d},cn=BenchUsers,cn=Accounts,{base_dn}"


def fmt_group_dn(i: int, base_dn: str) -> str:
    return f"cn=benchgrp{i:04d},cn=BenchGroups,cn=Accounts,{base_dn}"


def write_base(path: str, base_dn: str) -> None:
    with open(path, "w") as f:
        # Domain root
        f.write(f"""\
dn: {base_dn}
objectClass: top
objectClass: domain
dc: {base_dn.split(',')[0].split('=')[1]}
aci: (targetattr!="userPassword")(version 3.0; acl "Enable anonymous access"; allow (read, search, compare) userdn="ldap:///anyone";)

dn: cn=Accounts,{base_dn}
objectClass: nsContainer
cn: Accounts

dn: cn=BenchUsers,cn=Accounts,{base_dn}
objectClass: nsContainer
cn: BenchUsers

dn: cn=BenchGroups,cn=Accounts,{base_dn}
objectClass: nsContainer
cn: BenchGroups

dn: cn=NSSUsers,cn=Accounts,{base_dn}
objectClass: nsContainer
cn: NSSUsers

dn: cn=compat,cn=Accounts,{base_dn}
objectClass: nsContainer
cn: compat

""")


def write_users(path: str, n: int, base_dn: str) -> None:
    with open(path, "w") as f:
        for i in range(1, n + 1):
            uid = f"benchuser{i:04d}"
            uid_number = 10000 + i
            gid_number = 20000 + i
            f.write(f"""\
dn: uid={uid},cn=BenchUsers,cn=Accounts,{base_dn}
objectClass: posixAccount
objectClass: inetUser
uid: {uid}
uidNumber: {uid_number}
gidNumber: {gid_number}
cn: Bench User {i:04d}
gecos: Benchmark user {i:04d}
loginShell: /bin/sh
homeDirectory: /home/{uid}

""")


def write_groups(path: str, n_groups: int, n_users: int, members: int,
                 base_dn: str, seed: int = 42) -> None:
    rng = random.Random(seed)
    user_indices = list(range(1, n_users + 1))

    with open(path, "w") as f:
        for g in range(1, n_groups + 1):
            cn = f"benchgrp{g:04d}"
            gid_number = 30000 + g
            chosen = rng.sample(user_indices, min(members, n_users))

            f.write(f"""\
dn: cn={cn},cn=BenchGroups,cn=Accounts,{base_dn}
objectClass: posixGroup
objectClass: groupOfNames
cn: {cn}
gidNumber: {gid_number}
""")
            for idx in chosen:
                f.write(f"member: {fmt_user_dn(idx, base_dn)}\n")
            f.write("\n")


def write_wrap_passwd(path: str, n: int) -> None:
    """Write an /etc/passwd-format file for the NSS wrapper."""
    with open(path, "w") as f:
        for i in range(1, n + 1):
            uid = f"benchuser{i:04d}"
            uid_number = 10000 + i
            gid_number = 20000 + i
            f.write(f"{uid}:*:{uid_number}:{gid_number}:"
                    f"Bench User {i:04d}:/home/{uid}:/bin/sh\n")


def write_compat_config(path: str, base_dn: str) -> None:
    with open(path, "w") as f:
        f.write(f"""\
dn: cn=bench-users,cn=Schema Compatibility,cn=plugins,cn=config
objectClass: top
objectClass: extensibleObject
cn: bench-users
schema-compat-container-group: cn=compat,cn=Accounts,{base_dn}
schema-compat-container-rdn: cn=users
schema-compat-check-access: no
schema-compat-search-base: cn=BenchUsers,cn=Accounts,{base_dn}
schema-compat-search-filter: objectclass=posixaccount
schema-compat-entry-rdn: uid=%{{uid}}
schema-compat-entry-attribute: objectclass=posixaccount
schema-compat-entry-attribute: cn=%{{uid}}
schema-compat-entry-attribute: uidnumber=%{{uidnumber}}
schema-compat-entry-attribute: gidnumber=%{{gidnumber}}
schema-compat-entry-attribute: homedirectory=%{{homedirectory}}
schema-compat-entry-attribute: loginshell=%{{loginshell}}

dn: cn=bench-groups,cn=Schema Compatibility,cn=plugins,cn=config
objectClass: top
objectClass: extensibleObject
cn: bench-groups
schema-compat-container-group: cn=compat,cn=Accounts,{base_dn}
schema-compat-container-rdn: cn=groups
schema-compat-check-access: no
schema-compat-search-base: cn=BenchGroups,cn=Accounts,{base_dn}
schema-compat-search-filter: objectclass=posixgroup
schema-compat-entry-rdn: cn=%{{cn}}
schema-compat-entry-attribute: objectclass=posixgroup
schema-compat-entry-attribute: gidnumber=%{{gidnumber}}
schema-compat-entry-attribute: memberUid=%deref("member","uid")

dn: cn=bench-nss-users,cn=Schema Compatibility,cn=plugins,cn=config
objectClass: top
objectClass: extensibleObject
cn: bench-nss-users
schema-compat-container-group: cn=compat,cn=Accounts,{base_dn}
schema-compat-container-rdn: cn=nss-users
schema-compat-lookup-nsswitch: user
schema-compat-nsswitch-min-id: 0
schema-compat-check-access: no
schema-compat-search-base: cn=NSSUsers,cn=Accounts,{base_dn}
schema-compat-search-filter: objectclass=posixaccount
schema-compat-entry-rdn: uid=%{{uid}}
schema-compat-entry-attribute: objectclass=posixaccount
schema-compat-entry-attribute: cn=%{{uid}}
schema-compat-entry-attribute: uidnumber=%{{uidnumber}}
schema-compat-entry-attribute: gidnumber=%{{gidnumber}}
schema-compat-entry-attribute: homedirectory=%{{homedirectory}}
schema-compat-entry-attribute: loginshell=%{{loginshell}}
""")


def main() -> None:
    p = argparse.ArgumentParser(description="Generate benchmark LDIF files")
    p.add_argument("--users",       type=int, required=True, help="number of user entries")
    p.add_argument("--groups",      type=int, required=True, help="number of group entries")
    p.add_argument("--members",     type=int, required=True, help="member links per group")
    p.add_argument("--base-dn",     required=True,           help="LDAP base DN")
    p.add_argument("--out-dir",     required=True,           help="output directory")
    p.add_argument("--wrap-passwd", default=None,
                   help="write /etc/passwd-format file for NSS wrapper (optional)")
    args = p.parse_args()

    if args.users < 1:
        die("--users must be >= 1")
    if args.groups < 1:
        die("--groups must be >= 1")
    if args.members < 0:
        die("--members must be >= 0")

    os.makedirs(args.out_dir, exist_ok=True)

    base    = os.path.join(args.out_dir, "base.ldif")
    users   = os.path.join(args.out_dir, "users.ldif")
    groups  = os.path.join(args.out_dir, "groups.ldif")
    compat  = os.path.join(args.out_dir, "compat-config.ldif")

    print(f"Generating {args.users} users, {args.groups} groups "
          f"({args.members} members each)…", file=sys.stderr)

    write_base(base, args.base_dn)
    write_users(users, args.users, args.base_dn)
    write_groups(groups, args.groups, args.users, args.members, args.base_dn)
    write_compat_config(compat, args.base_dn)

    if args.wrap_passwd:
        write_wrap_passwd(args.wrap_passwd, args.users)

    print(f"LDIF written to {args.out_dir}", file=sys.stderr)


if __name__ == "__main__":
    main()
