#!/usr/bin/env bash
# Integration test runner for the Rust schema-compat plugin.
#
# Builds the Rust plugin, sets up a real 389-ds instance, and runs all
# test*-schema-* tests from the parent repo's tests/ directory unchanged.
#
# Usage:
#   bash run.sh [--valgrind] [--filter PATTERN] [--stop-on-fail]
#   CARGO_FLAGS=--release bash run.sh

set -euo pipefail
LC_ALL=C
export LC_ALL

# ── Path setup ────────────────────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUST_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
REPO_ROOT="$(cd "$RUST_DIR/.." && pwd)"
TESTDIR="$REPO_ROOT/tests"
BTESTDIR="$SCRIPT_DIR/build"
STATEDIR="$BTESTDIR/state"
CONFIGDIR="$BTESTDIR/config"

export BTESTDIR STATEDIR CONFIGDIR TESTDIR

# ── Argument parsing ──────────────────────────────────────────────────────────

USE_VALGRIND=0
FILTER=""
STOP_ON_FAIL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --valgrind)     USE_VALGRIND=1 ;;
        --filter)       FILTER="$2"; shift ;;
        --stop-on-fail) STOP_ON_FAIL=1 ;;
        *) echo "ERROR: Unknown flag: $1" >&2; exit 1 ;;
    esac
    shift
done

# ── Prerequisites ─────────────────────────────────────────────────────────────

die() { echo "ERROR: $*" >&2; exit 1; }

need() {
    command -v "$1" >/dev/null 2>&1 || die "Required tool not found: $1 — install it and retry"
}

need ns-slapd
need ldapadd
need ldapsearch
need ldapmodify
need ldapmodrdn
need ldapdelete
need ldapcompare
need gcc
need python3
need cargo

SLAPD="$(command -v ns-slapd)"
export SLAPD

# ── Build Rust plugin ─────────────────────────────────────────────────────────

echo "Building Rust plugin..."
(cd "$RUST_DIR" && cargo build ${CARGO_FLAGS:-})

if [[ "${CARGO_FLAGS:-}" == *"--release"* ]]; then
    PLUGIN_SO="$RUST_DIR/target/release/libschema_compat.so"
else
    PLUGIN_SO="$RUST_DIR/target/debug/libschema_compat.so"
fi

[[ -f "$PLUGIN_SO" ]] || die "Plugin not found after build: $PLUGIN_SO"
export PLUGIN_SO

# ── Compile helper tools ──────────────────────────────────────────────────────

LDIFSORT="$BTESTDIR/clients/ldifsort"
WRAPPERS_SO="$BTESTDIR/wrappers.so"
export LDIFSORT WRAPPERS_SO

mkdir -p "$BTESTDIR/clients"

# ldifsort.c uses #include "../../src/config.h" relative to tests/clients/.
# That file doesn't exist without ./configure, so we stub it.
LDIFSORT_SRC="$TESTDIR/clients/ldifsort.c"
CONFIG_H_STUB="$REPO_ROOT/src/config.h"

if [[ ! -f "$LDIFSORT" || "$LDIFSORT_SRC" -nt "$LDIFSORT" ]]; then
    echo "Compiling ldifsort..."
    echo "#pragma once" > "$CONFIG_H_STUB"
    gcc -o "$LDIFSORT" "$LDIFSORT_SRC" 2>&1
    gcc_rc=$?
    rm -f "$CONFIG_H_STUB"
    [[ $gcc_rc -eq 0 ]] || die "Failed to compile ldifsort"
fi

WRAP_NSS_SRC="$TESTDIR/wrap-nsswitch.c"
WRAP_PAM_SRC="$TESTDIR/wrap-pam.c"

if [[ -f "$WRAP_NSS_SRC" && -f "$WRAP_PAM_SRC" ]]; then
    if [[ ! -f "$WRAPPERS_SO" || "$WRAP_NSS_SRC" -nt "$WRAPPERS_SO" || "$WRAP_PAM_SRC" -nt "$WRAPPERS_SO" ]]; then
        echo "Compiling wrappers.so..."
        gcc -shared -fPIC -o "$WRAPPERS_SO" "$WRAP_NSS_SRC" "$WRAP_PAM_SRC" -ldl \
            || die "Failed to compile wrappers.so"
    fi
fi

# double_reg_fix.so — works around a 389-ds 3.2 startup bug where
# add_new_slapd_process is called twice without remove_slapd_process between
# the calls.  The second call finds lock/server/<PID> from the first call,
# assumes another slapd is already running, and exits(1).
DOUBLE_REG_FIX_SO="$BTESTDIR/double_reg_fix.so"
DBL_REG_FIX_SRC="$BTESTDIR/double_reg_fix.c"
export DOUBLE_REG_FIX_SO

cat > "$DBL_REG_FIX_SRC" << 'CSRC'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdatomic.h>

static atomic_int _add_new_call = 0;

/* 389-ds 3.2 calls add_new_slapd_process twice in main() without calling
 * remove_slapd_process between the two calls.  The second call finds the
 * lock/server/<PID> file created by the first call, concludes another slapd
 * is already running, and exits(1).  Suppress the duplicate call. */
int add_new_slapd_process(int s_type, int s_port, int detached)
{
    if (atomic_fetch_add(&_add_new_call, 1) >= 1)
        return 0;
    typedef int (*fn_t)(int, int, int);
    fn_t real = (fn_t)dlsym(RTLD_NEXT, "add_new_slapd_process");
    return real(s_type, s_port, detached);
}

/* 389-ds 3.2 ldbm_back_add has a while(rc!=0) loop that re-fetches present
 * state while rc is non-zero.  plugin_call_mmr_plugin_preop (called inside
 * the loop) returns LDAP_INSUFFICIENT_ACCESS (50) when no MMR (replication)
 * plugin is registered, because its rc variable is initialised to 50 and
 * never updated in the no-plugin path.  50 is positive, so the loop never
 * exits.  In the test environment there is no replication topology, so the
 * correct return value is LDAP_SUCCESS (0): proceed normally. */
int plugin_call_mmr_plugin_preop(void *pb, void *e, int flags)
{
    (void)pb; (void)e; (void)flags;
    return 0; /* LDAP_SUCCESS */
}

int plugin_call_mmr_plugin_postop(void *pb, void *e, int flags)
{
    (void)pb; (void)e; (void)flags;
    return 0; /* LDAP_SUCCESS */
}
CSRC

if [[ ! -f "$DOUBLE_REG_FIX_SO" || "$DBL_REG_FIX_SRC" -nt "$DOUBLE_REG_FIX_SO" ]]; then
    echo "Compiling double_reg_fix.so..."
    gcc -shared -fPIC -o "$DOUBLE_REG_FIX_SO" "$DBL_REG_FIX_SRC" -ldl \
        || die "Failed to compile double_reg_fix.so"
fi

# ── Pick a free port ──────────────────────────────────────────────────────────

PORT=$(python3 - <<'EOF'
import socket
s = socket.socket()
s.bind(('', 0))
print(s.getsockname()[1])
s.close()
EOF
)
export PORT

PW=password
export PW

TEST_USER="$(id -un)"
TEST_UID="$(id -u)"
TEST_GID="$(id -g)"

# ── Generate wrapper files for test36 ────────────────────────────────────────

TEST36_SRC="$TESTDIR/test36-schema-nsswitch"
TEST36_OUT="$BTESTDIR/test36-schema-nsswitch"
mkdir -p "$TEST36_OUT"

sed \
    -e "s|@test_user@|$TEST_USER|g" \
    -e "s|@test_uid@|$TEST_UID|g" \
    -e "s|@test_gid@|$TEST_GID|g" \
    "$TEST36_SRC/wrap_passwd.in" > "$TEST36_OUT/wrap_passwd"

# wrap_group is static; symlink it so it's visible in $TEST36_OUT.
[[ -e "$TEST36_OUT/wrap_group" ]] || ln -sf "$TEST36_SRC/wrap_group" "$TEST36_OUT/wrap_group"
# wrap_pam is written by before.sh via a relative path (matching the original
# run-tests.sh which used `pushd $subdir`).  Create a real empty file so that
# writing to ./wrap_pam from $BTESTDIR/$TEST/ lands here and $WRAPPERS_PAM_CREDS
# (which points to this file) reads the correct content.
touch "$TEST36_OUT/wrap_pam"

# ── Generate 389-ds config files ─────────────────────────────────────────────

mkdir -p "$CONFIGDIR"

BETXN_ATTR="nsslapd-pluginbetxn: on"
NIS_PORTMAP_ENV="nis_plugin_continue_without_portmap_for_testing_only_no_i_really_mean_that"
NIS_PROCESS_ENV="nis_plugin_process_uninteresting_updates_for_testing_only_no_i_really_mean_that"
SCHEMA_PROCESS_ENV="schema_compat_plugin_process_uninteresting_updates_for_testing_only_no_i_really_mean_that"
export NIS_PORTMAP_ENV NIS_PROCESS_ENV SCHEMA_PROCESS_ENV

do_subst() {
    # Apply @variable@ substitutions in priority order (specific paths first).
    # The NIS plugin SO is replaced with the schema-compat SO so that dlopen
    # succeeds; the entry is set disabled so ns-slapd never calls nis_plugin_init.
    sed \
        -e "s|@abs_top_builddir@/tests/state/|$STATEDIR/|g" \
        -e "s|@abs_top_builddir@/src/.libs/schemacompat-plugin\.so|$PLUGIN_SO|g" \
        -e "s|@abs_top_builddir@/src/.libs/nisserver-plugin\.so|$PLUGIN_SO|g" \
        -e "s|@abs_top_builddir@|$BTESTDIR|g" \
        -e "s|@abs_top_srcdir@/tests/config/schema|$CONFIGDIR/schema|g" \
        -e "s|@abs_top_srcdir@|$REPO_ROOT|g" \
        -e "s|@abs_builddir@|$BTESTDIR|g" \
        -e "s|@abs_srcdir@|$TESTDIR|g" \
        -e "s|@test_ldapport@|$PORT|g" \
        -e "s|@test_nisport@|65535|g" \
        -e "s|@test_basedn@|dc=example,dc=com|g" \
        -e "s|@test_user@|$TEST_USER|g" \
        -e "s|@TEST_PLUGIN_BETXN_ENABLE_OR_NOT@|$BETXN_ATTR|g" \
        -e "s|@TESTS_USE_REFINT@|true|g" \
        -e "s|@TESTS_USE_MEMBEROF@|true|g" \
        -e "s|@NIS_PLUGIN_CONTINUE_WITHOUT_PORTMAP_ENV@|$NIS_PORTMAP_ENV|g" \
        -e "s|@NIS_PLUGIN_PROCESS_UNINTERESTING_UPDATES_ENV@|$NIS_PROCESS_ENV|g" \
        -e "s|@SCHEMA_COMPAT_PLUGIN_PROCESS_UNINTERESTING_UPDATES_ENV@|$SCHEMA_PROCESS_ENV|g" \
        -e "s|@TRACE_CMD@||g" \
        "$1" | \
    awk '
        /^dn: cn=NIS Server,/   { in_nis=1 }
        /^dn: cn=DES,/          { skip=1; next }
        /^dn: cn=HTTP Client,/  { skip=1; next }
        skip && /^$/ { skip=0; next }
        skip { next }
        in_nis && /^nsslapd-pluginEnabled: on$/ { print "nsslapd-pluginEnabled: off"; next }
        in_nis && /^nsslapd-pluginInitfunc:/ { print "nsslapd-pluginInitfunc: schema_compat_plugin_init"; next }
        in_nis && /^$/ { in_nis=0 }
        { print }
    '
}

do_subst "$TESTDIR/config/dse.ldif.initial.in" \
    | sed '/^nsslapd-idl-switch: new$/a nsslapd-backend-implement: mdb' \
    > "$CONFIGDIR/dse.ldif.initial"

for fragment in refint memberof mep usn; do
    do_subst "$TESTDIR/config/dse.ldif.${fragment}.in" \
        > "$CONFIGDIR/dse.ldif.${fragment}"
done

# referint's pre-modify hook (referint_validate_config) checks SLAPI_ENTRY_PRE_OP
# (slot 52) before checking the target DN.  Slot 52 is only populated inside
# be->be_modify (dse.c:2062), which runs AFTER type-405 (PRE_MODIFY) plugins fire.
# With plugintype=postoperation the hook fires at type 405 where slot 52 is NULL,
# causing it to return LDAP_OPERATIONS_ERROR without sending a result — the client
# then hangs forever.  betxnpostoperation fires at type 461 (BE_TXN_POST_MODIFY),
# inside be->be_modify, where slot 52 is already set, so the hook proceeds correctly.
sed -i 's/^nsslapd-plugintype: postoperation$/nsslapd-plugintype: betxnpostoperation/' \
    "$CONFIGDIR/dse.ldif.refint"

# memberof with postoperation+betxn=on registers both betxn_post_add (fires inside
# the write transaction) and post_add (fires after commit), causing it to process
# group-membership changes twice.  The second firing crashes in 389-ds 3.2 LMDB
# because it encounters inconsistent transaction state.  Switching to
# betxnpostoperation (without betxn=on) makes memberof fire exactly once, inside
# the transaction, via the betxn callback — the same semantics as betxn=on but
# without the duplicate post-commit firing.
sed -i \
    -e 's/^nsslapd-plugintype: postoperation$/nsslapd-plugintype: betxnpostoperation/' \
    -e '/^nsslapd-pluginbetxn: on$/d' \
    "$CONFIGDIR/dse.ldif.memberof"

# Generate PAM PTA plugin entry required by 389-ds 3.2's upgrade_pam_pta_default_config.
# Without this entry the upgrade function fails and ns-slapd exits before listening.
# The entry is disabled (nsslapd-pluginEnabled: off); it exists only to satisfy the check.
cat > "$CONFIGDIR/dse.ldif.pam_pta" << 'LDIF'
dn: cn=PAM Pass Through Auth,cn=plugins,cn=config
objectClass: top
objectClass: nsSlapdPlugin
objectClass: extensibleObject
objectClass: pamConfig
cn: PAM Pass Through Auth
nsslapd-pluginPath: libpam-passthru-plugin
nsslapd-pluginInitfunc: pam_passthruauth_init
nsslapd-pluginType: betxnpreoperation
nsslapd-pluginEnabled: off
nsslapd-pluginLoadGlobal: true
nsslapd-plugin-depends-on-type: database
pamMissingSuffix: ALLOW
pamExcludeSuffix: cn=config
pamIDMapMethod: RDN
pamIDAttr: notUsedWithRDNMethod
pamFallback: FALSE
pamSecure: TRUE
pamService: ldapserver
LDIF

# Build schema dir: system schema (current versions) + test-specific additions.
# The test repo's copies of standard schemas are outdated and cause OID
# conflicts with newer 389-ds, so we use the system versions as the base.
SYSTEM_SCHEMA_DIR=/usr/share/dirsrv/schema
mkdir -p "$CONFIGDIR/schema"
for f in "$SYSTEM_SCHEMA_DIR"/*.ldif; do
    ln -sf "$f" "$CONFIGDIR/schema/$(basename "$f")"
done
# 10rfc2307.ldif in the test tree overlaps with the system's 10rfc2307compat.ldif
# (same OIDs, different file name) — skip it to avoid duplicate-definition errors.
for f in "$TESTDIR/config/schema"/*.ldif; do
    bn="$(basename "$f")"
    if [[ "$bn" == "10rfc2307.ldif" ]]; then continue; fi
    if [[ ! -e "$SYSTEM_SCHEMA_DIR/$bn" ]]; then
        ln -sf "$f" "$CONFIGDIR/schema/$bn"
    fi
done

# ── LDAP helper functions (exported to test scripts) ──────────────────────────

simplebind() { ldapsearch  -H "ldap://localhost:$PORT" -x -b '' -s base dn: "$@"; }
add()        { ldapadd     -H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW" "$@"; }
modify()     { ldapmodify  -H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW" "$@"; }
modrdn()     { ldapmodrdn  -H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW" "$@"; }
delete()     { ldapdelete  -H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW" "$@"; }
search()     { ldapsearch  -H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW" "$@"; }
compare()    { ldapcompare -H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW" "$@"; }
export -f simplebind add modify modrdn delete search compare

settle() { sleep 5; }

# ── Cleanup trap ──────────────────────────────────────────────────────────────

_cleanup() {
    stopslapd
}
trap _cleanup EXIT

# ── stopslapd ─────────────────────────────────────────────────────────────────

stopslapd() {
    [[ -s "$STATEDIR/pid" ]] || return 0
    local pid
    pid="$(cat "$STATEDIR/pid")"
    kill -s HUP "$pid" 2>/dev/null || true
    sleep 1
    if kill -s 0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        sleep 1
        if kill -s 0 "$pid" 2>/dev/null; then
            kill -s 9 "$pid" 2>/dev/null || true
            sleep 1
        fi
    fi
    kill -s 0 "$pid" 2>/dev/null || rm -f "$STATEDIR/pid"
    # Remove stale lock files left by the killed process so the next server
    # start (or offline ldif2db import) is not blocked by a false-positive
    # "another slapd is already running" error.
    rm -rf "$STATEDIR/lock/server"
}

# ── startslapd ────────────────────────────────────────────────────────────────
# Usage: startslapd [test_dse_ldif] [test_userroot_ldif]

startslapd() {
    local test_dse="${1:-}"
    local test_userroot="${2:-}"

    stopslapd
    rm -rf "$STATEDIR/db"

    local d
    for d in bak db/userRoot ldif lock log tmp run; do
        mkdir -p "$STATEDIR/$d"
    done

    # Assemble dse.ldif from base + optional plugin fragments + test override.
    # Each fragment is appended with a leading blank line to ensure LDIF entry
    # separators are present even when a fragment file lacks a trailing newline.
    append_ldif() {
        local f="$1"
        [[ -s "$f" ]] || return 0
        printf '\n' >> "$CONFIGDIR/dse.ldif"
        cat "$f"    >> "$CONFIGDIR/dse.ldif"
    }

    cat "$CONFIGDIR/dse.ldif.initial" > "$CONFIGDIR/dse.ldif"
    append_ldif "$CONFIGDIR/dse.ldif.pam_pta"
    [[ -s "$TESTDIR/$TEST/plugin-skip-refint.txt" ]]   || append_ldif "$CONFIGDIR/dse.ldif.refint"
    [[ -s "$TESTDIR/$TEST/plugin-skip-memberof.txt" ]]  || append_ldif "$CONFIGDIR/dse.ldif.memberof"
    [[ -s "$TESTDIR/$TEST/plugin-skip-mep.txt" ]]       || append_ldif "$CONFIGDIR/dse.ldif.mep"
    [[ -s "$TESTDIR/$TEST/plugin-skip-usn.txt" ]]       || append_ldif "$CONFIGDIR/dse.ldif.usn"

    local process_all=0
    [[ -s "$TESTDIR/$TEST/plugin-process-all.txt" ]] && process_all=1

    [[ -n "$test_dse" && -s "$test_dse" ]] && append_ldif "$test_dse"

    if [[ -x "$TESTDIR/$TEST/edit-dse-config.sh" ]]; then
        "$TESTDIR/$TEST/edit-dse-config.sh" "$CONFIGDIR/dse.ldif" \
            || { echo "ERROR: edit-dse-config.sh failed for $TEST" >&2; return 1; }
    fi

    # Import initial data offline to bypass all plugin hooks.
    # Loading groups with member attributes via ldapadd triggers the memberof
    # betxnpostoperation hook, which tries to add memberOf to group entries.
    # Group schema (posixgroup/groupofnames) has no memberOf in its MAY list,
    # so the modify returns LDAP_OBJECT_CLASS_VIOLATION.  In betxnpostoperation
    # mode this error aborts the original ldapadd transaction and the client
    # receives a failure.  Offline ldif2db import skips all plugin hooks
    # entirely; memberof only fires on live LDAP modifications after startup.
    local combined_ldif="$BTESTDIR/combined_userroot.ldif"
    cat "$TESTDIR/config/userRoot.ldif" > "$combined_ldif"
    if [[ -n "$test_userroot" && -s "$test_userroot" ]]; then
        printf '\n' >> "$combined_ldif"
        cat "$test_userroot" >> "$combined_ldif"
    fi
    LD_PRELOAD="$DOUBLE_REG_FIX_SO" \
        "$SLAPD" ldif2db -D "$CONFIGDIR" -n userRoot -i "$combined_ldif" \
        >/dev/null 2>&1 || {
        echo "ERROR: ldif2db offline import failed for $TEST" >&2
        tail -20 "$STATEDIR/log/errors" 2>/dev/null >&2 || true
        return 1
    }

    # Build env array for slapd invocation.
    local slapd_env=(
        "${NIS_PORTMAP_ENV}=1"
        "${NIS_PROCESS_ENV}=${process_all}"
        "${SCHEMA_PROCESS_ENV}=${process_all}"
    )

    local need_wrappers="$TESTDIR/$TEST/plugin-need-wrappers.txt"
    local old_ld_preload="${LD_PRELOAD:-}"
    # Always inject the double-registration fix for 389-ds 3.2 startup bug.
    local preload_libs="${DOUBLE_REG_FIX_SO}"

    if [[ -s "$need_wrappers" ]]; then
        # Expand only $BTESTDIR and $TEST in each VAR=value line from the file.
        local line expanded
        while IFS= read -r line; do
            expanded="${line/\$BTESTDIR/$BTESTDIR}"
            expanded="${expanded/\$TEST/$TEST}"
            slapd_env+=("$expanded")
        done < "$need_wrappers"
        preload_libs="${WRAPPERS_SO}:${preload_libs}"
    fi

    LD_PRELOAD="${preload_libs}${old_ld_preload:+:$old_ld_preload}"
    export LD_PRELOAD

    # Run ns-slapd in non-daemon (foreground) mode with -d 0 so LD_PRELOAD is
    # preserved in the server process — daemon mode forks a child that clears
    # the inherited environment before this script can observe it.  The server
    # is still backgrounded explicitly with &.
    if [[ $USE_VALGRIND -eq 1 ]]; then
        env "${slapd_env[@]}" \
            valgrind \
                --leak-check=full \
                --num-callers=50 \
                --track-origins=yes \
                --suppressions="$TESTDIR/slapi-nis.supp" \
                --error-exitcode=1 \
                --log-file="$STATEDIR/valgrind.log" \
            "$SLAPD" -D "$CONFIGDIR" -d 0 -i "$STATEDIR/pid" &
    else
        env "${slapd_env[@]}" \
            "$SLAPD" -D "$CONFIGDIR" -d 0 -i "$STATEDIR/pid" &
    fi
    local slapd_bg_pid=$!

    # Restore LD_PRELOAD for the test scripts (the server has already forked).
    if [[ -n "$old_ld_preload" ]]; then
        LD_PRELOAD="$old_ld_preload"
        export LD_PRELOAD
    else
        unset LD_PRELOAD
    fi

    # Poll until the server accepts LDAP connections (up to 60 seconds).
    # Use an anonymous rootDSE read (no write transaction) for the readiness
    # check so we don't trigger the mdb write-lock re-entrancy deadlock before
    # the uniqueid2entry interceptor is in place.
    local i max=60
    for i in $(seq 1 $max); do
        sleep 1
        if ldapsearch -H "ldap://localhost:$PORT" -x -b '' -s base dn: \
                >/dev/null 2>&1; then
            break
        fi
        if [[ $i -eq $max ]]; then
            echo "ERROR: server did not start within ${max}s for $TEST" >&2
            kill "$slapd_bg_pid" 2>/dev/null || true
            return 1
        fi
    done

    # Data was loaded offline by ldif2db above; no ldapadd step needed here.
}

# ── File comparison helpers ───────────────────────────────────────────────────

probably=""

file_compare() {
    probably=""
    local tmp1 tmp2 rc
    tmp1=$(mktemp)
    tmp2=$(mktemp)
    # Strip trailing blank lines and trailing whitespace per line so that
    # ldapadd/ldapsearch version differences don't cause spurious failures.
    # OpenLDAP 2.6+ adds a trailing space to "# requesting:" header lines.
    { tac "$1" | sed '/./,$!d' | tac | sed 's/[[:space:]]*$//'; } > "$tmp1"
    { tac "$2" | sed '/./,$!d' | tac | sed 's/[[:space:]]*$//'; } > "$tmp2"
    if ! cmp -s "$tmp1" "$tmp2"; then
        if diff -u -i "$tmp1" "$tmp2" >/dev/null 2>&1; then
            probably="(probably) "
        fi
    fi
    diff -u -i "$tmp1" "$tmp2" >/dev/null 2>&1
    rc=$?
    rm -f "$tmp1" "$tmp2"
    return $rc
}

show_diff() {
    diff -u "$@" | sed -r \
        -e "s|^--- .*/(.*)$|--- \1|" \
        -e "s|^\+\+\+ .*/(.*)$|+++ \1|"
}

# ── Test loop ─────────────────────────────────────────────────────────────────

TESTS_USE_REFINT=true
TESTS_USE_MEMBEROF=true
TESTS_USE_MANAGED_ENTRIES=true
TESTS_USE_BETXN=true
export TESTS_USE_REFINT TESTS_USE_MEMBEROF TESTS_USE_MANAGED_ENTRIES TESTS_USE_BETXN

PASS=0
FAIL=0
SKIP=0

for TEST_DIR in "$TESTDIR"/test*-schema-*; do
    TEST="$(basename "$TEST_DIR")"
    export TEST

    [[ -n "$FILTER" && "$TEST" != *"$FILTER"* ]] && continue

    # Skip tests that need plugins we don't enable.
    if ! $TESTS_USE_REFINT; then
        if [[ -s "$TESTDIR/$TEST/plugin-need-refint.txt" ]]; then
            echo "Skipping $TEST: needs refint plugin"
            SKIP=$((SKIP + 1)); continue
        fi
    fi
    if ! $TESTS_USE_MEMBEROF; then
        if [[ -s "$TESTDIR/$TEST/plugin-need-memberof.txt" ]]; then
            echo "Skipping $TEST: needs memberof plugin"
            SKIP=$((SKIP + 1)); continue
        fi
    fi
    if ! $TESTS_USE_MANAGED_ENTRIES; then
        if [[ -s "$TESTDIR/$TEST/plugin-need-mep.txt" ]]; then
            echo "Skipping $TEST: needs managed entries plugin"
            SKIP=$((SKIP + 1)); continue
        fi
    fi
    if ! $TESTS_USE_BETXN; then
        if [[ -s "$TESTDIR/$TEST/plugin-need-betxn.txt" ]]; then
            echo "Skipping $TEST: needs backend transaction support"
            SKIP=$((SKIP + 1)); continue
        fi
    fi
    if [[ -s "$TESTDIR/$TEST/plugin-need-wrappers.txt" ]]; then
        if [[ ! -s "$WRAPPERS_SO" ]]; then
            echo "Skipping $TEST: needs test wrappers (wrappers.so not built)"
            SKIP=$((SKIP + 1)); continue
        fi
    fi

    OUT_DIR="$BTESTDIR/output/$TEST"
    mkdir -p "$OUT_DIR"

    # Build the env prefix used when running test scripts (WRAPPERS_* vars only,
    # not LD_PRELOAD — that is only for the slapd process itself).
    has_wrappers=0
    wrappers_env=()
    if [[ -s "$TESTDIR/$TEST/plugin-need-wrappers.txt" ]]; then
        has_wrappers=1
        local wline wexpanded
        while IFS= read -r wline; do
            wexpanded="${wline/\$BTESTDIR/$BTESTDIR}"
            wexpanded="${wexpanded/\$TEST/$TEST}"
            wrappers_env+=("$wexpanded")
        done < "$TESTDIR/$TEST/plugin-need-wrappers.txt"
    fi

    if ! startslapd "$TESTDIR/$TEST/dse.ldif" "$TESTDIR/$TEST/userRoot.ldif"; then
        echo "$TEST: FAIL (server failed to start)"
        FAIL=$((FAIL + 1))
        stopslapd
        [[ $STOP_ON_FAIL -eq 1 ]] && exit 1
        continue
    fi

    test_ok=1
    probably=""
    last_probably=""

    for phase in before change after; do
        script="$TESTDIR/$TEST/${phase}.sh"
        golden="$TESTDIR/$TEST/${phase}.txt"
        outfile="$OUT_DIR/${phase}.out"

        [[ -x "$script" ]] || continue

        settle

        # Run in $BTESTDIR/$TEST so that test scripts writing relative paths
        # (e.g. `cat > wrap_pam`) land in the per-test build directory where
        # $WRAPPERS_PAM_CREDS points, matching the original run-tests.sh which
        # used `pushd $subdir` to change into the test source directory.
        mkdir -p "$BTESTDIR/$TEST"
        if [[ $has_wrappers -eq 1 ]]; then
            (cd "$BTESTDIR/$TEST" && env "${wrappers_env[@]}" "$script") > "$outfile" 2>&1 || true
        else
            (cd "$BTESTDIR/$TEST" && "$script") > "$outfile" 2>&1 || true
        fi

        if [[ -r "$golden" ]]; then
            if ! file_compare "$golden" "$outfile"; then
                echo "$TEST:"
                show_diff "$golden" "$outfile"
                test_ok=0
                break
            fi
            last_probably="$probably"
        fi
    done

    # If no standard golden files, run post.sh if present.
    if [[ $test_ok -eq 1 ]] && \
       [[ ! -r "$TESTDIR/$TEST/before.txt" ]] && \
       [[ ! -r "$TESTDIR/$TEST/after.txt" ]]; then
        if [[ -x "$TESTDIR/$TEST/post.sh" ]]; then
            if ! "$TESTDIR/$TEST/post.sh" "$OUT_DIR/before.out" "$OUT_DIR/after.out"; then
                echo "$TEST:"
                show_diff "$OUT_DIR/before.out" "$OUT_DIR/after.out"
                test_ok=0
            fi
        fi
    fi

    stopslapd

    # Valgrind log check.
    if [[ $USE_VALGRIND -eq 1 && -f "$STATEDIR/valgrind.log" ]]; then
        if ! grep -q "ERROR SUMMARY: 0 errors" "$STATEDIR/valgrind.log"; then
            echo "$TEST: FAIL (valgrind errors — see $STATEDIR/valgrind.log)"
            test_ok=0
        fi
    fi

    if [[ $test_ok -eq 1 ]]; then
        PASS=$((PASS + 1))
        desc=""
        [[ -s "$TESTDIR/$TEST/description.txt" ]] \
            && desc=" ($(head -n 1 "$TESTDIR/$TEST/description.txt"))"
        echo "${TEST}${desc}: ${last_probably}OK"
    else
        FAIL=$((FAIL + 1))
        if [[ $STOP_ON_FAIL -eq 1 ]]; then
            echo ""
            echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"
            exit 1
        fi
    fi
done

echo ""
echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"
[[ $FAIL -eq 0 ]]
