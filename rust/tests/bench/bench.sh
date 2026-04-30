#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# bench.sh — LDAP load benchmark for the schema-compat plugin.
#
# Builds the Rust plugin (or uses the pre-built C plugin), starts a 389-ds
# instance, generates a configurable LDAP dataset, then runs concurrent C
# clients in one or more modes:
#
#   update-read      write + read against the source tree
#   read-source      read-only against the source tree
#   read-compat      read-only against the LDAP-backed compat tree
#   read-nss-compat  read-only against the NSS-backed compat tree
#
# Usage:
#   bash bench.sh [options]
#     --users N            posixAccount entries to generate   (default 200)
#     --groups N           posixGroup entries to generate     (default 40)
#     --members N          member: links per group             (default 10)
#     --update-clients N   update+read client count            (default 4)
#     --source-readers N   source-tree reader count            (default 4)
#     --compat-readers N   compat-tree reader count            (default 4)
#     --nss-readers N      NSS-backed compat-tree reader count (default 0)
#     --duration SECS      how long to run clients             (default 30)
#     --c-plugin           use the C plugin instead of building Rust
#     --valgrind TOOL      wrap ns-slapd with valgrind (massif|memcheck)
#     --rss-track          sample ns-slapd RSS every 500 ms during the run
#
# Environment:
#   CARGO_FLAGS=--release  build the release Rust plugin instead of debug
#   PLUGIN_SO=PATH         use a specific plugin .so (skips build entirely)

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
DATADIR="$BTESTDIR/data"
RESULTS_DIR="$BTESTDIR/results"

export BTESTDIR STATEDIR CONFIGDIR TESTDIR

# ── Argument parsing ──────────────────────────────────────────────────────────

USERS=200
NGROUPS=40
MEMBERS=10
UPDATE_CLIENTS=4
SOURCE_READERS=4
COMPAT_READERS=4
NSS_READERS=0
DURATION=30
USE_C_PLUGIN=0
VALGRIND_TOOL=
RSS_TRACK=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --users)           USERS="$2";           shift ;;
        --groups)          NGROUPS="$2";         shift ;;
        --members)         MEMBERS="$2";         shift ;;
        --update-clients)  UPDATE_CLIENTS="$2";  shift ;;
        --source-readers)  SOURCE_READERS="$2";  shift ;;
        --compat-readers)  COMPAT_READERS="$2";  shift ;;
        --nss-readers)     NSS_READERS="$2";     shift ;;
        --duration)        DURATION="$2";        shift ;;
        --c-plugin)        USE_C_PLUGIN=1 ;;
        --valgrind)        VALGRIND_TOOL="$2";   shift ;;
        --rss-track)       RSS_TRACK=1 ;;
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
need gcc
need python3

C_PLUGIN_SO="$REPO_ROOT/src/.libs/schemacompat-plugin.so"

if [[ -n "${PLUGIN_SO:-}" ]]; then
    : # explicit override — cargo not needed
elif [[ "$USE_C_PLUGIN" -eq 1 ]]; then
    : # --c-plugin — cargo not needed
else
    need cargo
fi

SLAPD="$(command -v ns-slapd)"
export SLAPD

# ── Select / build plugin ─────────────────────────────────────────────────────

if [[ -n "${PLUGIN_SO:-}" ]]; then
    echo "Using pre-built plugin: $PLUGIN_SO"
    [[ -f "$PLUGIN_SO" ]] || die "Plugin not found: $PLUGIN_SO"
elif [[ "$USE_C_PLUGIN" -eq 1 ]]; then
    if [[ ! -f "$C_PLUGIN_SO" ]]; then
        echo "Building C plugin..."
        need make
        (cd "$REPO_ROOT" && \
            { [[ -f Makefile ]] || ./autogen.sh && ./configure; } && \
            make -C src schemacompat-plugin.la -j"$(nproc)") \
            || die "C plugin build failed — run ./configure in $REPO_ROOT first"
    fi
    PLUGIN_SO="$C_PLUGIN_SO"
    echo "Using C plugin: $PLUGIN_SO"
else
    echo "Building Rust plugin..."
    (cd "$RUST_DIR" && cargo build ${CARGO_FLAGS:-})

    if [[ "${CARGO_FLAGS:-}" == *"--release"* ]]; then
        PLUGIN_SO="$RUST_DIR/target/release/libschema_compat.so"
    else
        PLUGIN_SO="$RUST_DIR/target/debug/libschema_compat.so"
    fi

    [[ -f "$PLUGIN_SO" ]] || die "Plugin not found after build: $PLUGIN_SO"
fi
export PLUGIN_SO

# ── Compile bench_client ──────────────────────────────────────────────────────

BENCH_CLIENT="$BTESTDIR/bench_client"
mkdir -p "$BTESTDIR"

if [[ ! -f "$BENCH_CLIENT" || "$SCRIPT_DIR/bench_client.c" -nt "$BENCH_CLIENT" ]]; then
    echo "Compiling bench_client..."
    gcc -O2 -Wall -Wextra -o "$BENCH_CLIENT" "$SCRIPT_DIR/bench_client.c" \
        -lldap -llber \
        || die "Failed to compile bench_client (is openldap-devel installed?)"
fi

# ── Compile double_reg_fix.so ─────────────────────────────────────────────────
# Works around a 389-ds 3.2 startup bug where add_new_slapd_process is called
# twice; the second call finds the lock file from the first and exits(1).

DOUBLE_REG_FIX_SO="$BTESTDIR/double_reg_fix.so"
DBL_REG_FIX_SRC="$BTESTDIR/double_reg_fix.c"

cat > "$DBL_REG_FIX_SRC" << 'CSRC'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdatomic.h>

static atomic_int _add_new_call = 0;

int add_new_slapd_process(int s_type, int s_port, int detached)
{
    if (atomic_fetch_add(&_add_new_call, 1) >= 1)
        return 0;
    typedef int (*fn_t)(int, int, int);
    fn_t real = (fn_t)dlsym(RTLD_NEXT, "add_new_slapd_process");
    return real(s_type, s_port, detached);
}

int plugin_call_mmr_plugin_preop(void *pb, void *e, int flags)
{
    (void)pb; (void)e; (void)flags;
    return 0;
}

int plugin_call_mmr_plugin_postop(void *pb, void *e, int flags)
{
    (void)pb; (void)e; (void)flags;
    return 0;
}
CSRC

if [[ ! -f "$DOUBLE_REG_FIX_SO" || "$DBL_REG_FIX_SRC" -nt "$DOUBLE_REG_FIX_SO" ]]; then
    echo "Compiling double_reg_fix.so..."
    gcc -shared -fPIC -o "$DOUBLE_REG_FIX_SO" "$DBL_REG_FIX_SRC" -ldl \
        || die "Failed to compile double_reg_fix.so"
fi

# ── Compile wrappers.so ───────────────────────────────────────────────────────
# LD_PRELOAD intercept for getpwnam_r / getgrnam_r; serves entries from the
# flat files pointed to by WRAPPERS_PASSWD / WRAPPERS_GROUP.

WRAPPERS_SO="$BTESTDIR/wrappers.so"
if [[ ! -f "$WRAPPERS_SO" || \
      "$TESTDIR/wrap-nsswitch.c" -nt "$WRAPPERS_SO" || \
      "$TESTDIR/wrap-pam.c"      -nt "$WRAPPERS_SO" ]]; then
    echo "Compiling wrappers.so..."
    gcc -shared -fPIC -o "$WRAPPERS_SO" \
        "$TESTDIR/wrap-nsswitch.c" "$TESTDIR/wrap-pam.c" -ldl \
        || die "Failed to compile wrappers.so"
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

WRAP_PASSWD="$DATADIR/wrap_passwd"

TEST_USER="$(id -un)"

# ── Generate 389-ds config files ─────────────────────────────────────────────

mkdir -p "$CONFIGDIR"

NIS_PORTMAP_ENV="nis_plugin_continue_without_portmap_for_testing_only_no_i_really_mean_that"
NIS_PROCESS_ENV="nis_plugin_process_uninteresting_updates_for_testing_only_no_i_really_mean_that"
SCHEMA_PROCESS_ENV="schema_compat_plugin_process_uninteresting_updates_for_testing_only_no_i_really_mean_that"
BETXN_ATTR="nsslapd-pluginbetxn: on"
export NIS_PORTMAP_ENV NIS_PROCESS_ENV SCHEMA_PROCESS_ENV

do_subst() {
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

# Fix referint plugin type (must fire at betxnpostoperation, not postoperation).
sed -i 's/^nsslapd-plugintype: postoperation$/nsslapd-plugintype: betxnpostoperation/' \
    "$CONFIGDIR/dse.ldif.refint"

# Fix memberof: switch to betxnpostoperation and drop the betxn=on attribute
# so it fires exactly once (inside the transaction, not twice).
sed -i \
    -e 's/^nsslapd-plugintype: postoperation$/nsslapd-plugintype: betxnpostoperation/' \
    -e '/^nsslapd-pluginbetxn: on$/d' \
    "$CONFIGDIR/dse.ldif.memberof"

# Add the PAM PTA stub entry required by 389-ds 3.2's upgrade check.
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

# Schema: prefer system copies to avoid OID conflicts with newer 389-ds.
SYSTEM_SCHEMA_DIR=/usr/share/dirsrv/schema
mkdir -p "$CONFIGDIR/schema"
for f in "$SYSTEM_SCHEMA_DIR"/*.ldif; do
    ln -sf "$f" "$CONFIGDIR/schema/$(basename "$f")"
done
for f in "$TESTDIR/config/schema"/*.ldif; do
    bn="$(basename "$f")"
    if [[ "$bn" == "10rfc2307.ldif" ]]; then continue; fi
    if [[ ! -e "$SYSTEM_SCHEMA_DIR/$bn" ]]; then
        ln -sf "$f" "$CONFIGDIR/schema/$bn"
    fi
done

# ── Server lifecycle helpers ──────────────────────────────────────────────────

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
    rm -rf "$STATEDIR/lock/server"
}

startslapd() {
    stopslapd
    rm -rf "$STATEDIR/db"

    local d
    for d in bak db/userRoot ldif lock log tmp run; do
        mkdir -p "$STATEDIR/$d"
    done

    # Assemble dse.ldif: base + PAM PTA + refint + memberof + mep + usn.
    # The benchmark does not load a test-specific overlay.
    cat "$CONFIGDIR/dse.ldif.initial" > "$CONFIGDIR/dse.ldif"
    for f in pam_pta refint memberof mep usn; do
        local frag="$CONFIGDIR/dse.ldif.${f}"
        if [[ -s "$frag" ]]; then
            printf '\n' >> "$CONFIGDIR/dse.ldif"
            cat "$frag"  >> "$CONFIGDIR/dse.ldif"
        fi
    done

    # Import the base tree offline (no benchmark data yet — loaded live below).
    LD_PRELOAD="$DOUBLE_REG_FIX_SO" \
        "$SLAPD" ldif2db -D "$CONFIGDIR" -n userRoot \
        -i "$DATADIR/base.ldif" \
        >/dev/null 2>&1 || {
        echo "ERROR: ldif2db offline import failed" >&2
        tail -20 "$STATEDIR/log/errors" 2>/dev/null >&2 || true
        return 1
    }

    local slapd_env=(
        "${NIS_PORTMAP_ENV}=1"
        "${NIS_PROCESS_ENV}=0"
        "${SCHEMA_PROCESS_ENV}=0"
        "WRAPPERS_PASSWD=${WRAP_PASSWD}"
    )

    local valgrind_args=()
    if [[ -n "$VALGRIND_TOOL" ]]; then
        valgrind_args=(
            valgrind --tool="$VALGRIND_TOOL"
            --log-file="$STATEDIR/valgrind.log"
        )
        case "$VALGRIND_TOOL" in
            massif)
                valgrind_args+=(
                    --pages-as-heap=no
                    --time-unit=ms
                    --massif-out-file="$STATEDIR/massif.out"
                )
                ;;
            memcheck)
                valgrind_args+=(
                    --leak-check=full
                    --track-origins=yes
                    --num-callers=30
                    --error-exitcode=1
                    --suppressions="$TESTDIR/slapi-nis.supp"
                )
                ;;
        esac
        echo "Running ns-slapd under valgrind --tool=$VALGRIND_TOOL (this will be slow)..."
    fi

    env "${slapd_env[@]}" \
        LD_PRELOAD="$DOUBLE_REG_FIX_SO:$WRAPPERS_SO" \
        "${valgrind_args[@]}" \
        "$SLAPD" -D "$CONFIGDIR" -d 0 -i "$STATEDIR/pid" &
    local slapd_bg_pid=$!
    unset LD_PRELOAD

    local i max=60
    for i in $(seq 1 $max); do
        sleep 1
        if ldapsearch -H "ldap://localhost:$PORT" -x -b '' -s base dn: \
                >/dev/null 2>&1; then
            break
        fi
        if [[ $i -eq $max ]]; then
            echo "ERROR: server did not start within ${max}s" >&2
            kill "$slapd_bg_pid" 2>/dev/null || true
            return 1
        fi
    done
}

_cleanup() {
    # Kill any lingering client processes before stopping the server.
    kill $(jobs -p 2>/dev/null) 2>/dev/null || true
    wait 2>/dev/null || true
    stopslapd
}
trap _cleanup EXIT

# ── Generate LDIF ─────────────────────────────────────────────────────────────

echo "Generating LDIF (users=$USERS, groups=$NGROUPS, members=$MEMBERS)..."
mkdir -p "$DATADIR"
python3 "$SCRIPT_DIR/gen_ldif.py" \
    --users       "$USERS" \
    --groups      "$NGROUPS" \
    --members     "$MEMBERS" \
    --base-dn     "dc=example,dc=com" \
    --wrap-passwd "$WRAP_PASSWD" \
    --out-dir     "$DATADIR"

# ── Start server ──────────────────────────────────────────────────────────────

echo "Starting 389-ds on port $PORT..."
startslapd

LDAP_ARGS=(-H "ldap://localhost:$PORT" -x -D "cn=Directory Manager" -w "$PW")

# ── Load benchmark data ───────────────────────────────────────────────────────

echo "Loading users ($USERS entries)..."
ldapadd "${LDAP_ARGS[@]}" -f "$DATADIR/users.ldif" -c >/dev/null

echo "Loading groups ($NGROUPS entries)..."
ldapadd "${LDAP_ARGS[@]}" -f "$DATADIR/groups.ldif" -c >/dev/null

# Let the memberof plugin settle before adding the schema-compat config.
sleep 2

echo "Loading schema-compat configuration..."
ldapadd "${LDAP_ARGS[@]}" -f "$DATADIR/compat-config.ldif" >/dev/null

# Allow the schema-compat priming scan to complete (SCAN_DELAY_SECS = 5 in
# the plugin, plus some I/O time).
echo "Waiting for compat-tree priming scan..."
sleep 8

# ── Spawn clients ─────────────────────────────────────────────────────────────

mkdir -p "$RESULTS_DIR"
rm -f "$RESULTS_DIR"/*.out

CLIENT_PIDS=()

start_client() {
    local mode="$1" idx="$2"
    local out="$RESULTS_DIR/${mode}.${idx}.out"
    "$BENCH_CLIENT" \
        --mode   "$mode" \
        --host   "127.0.0.1" \
        --port   "$PORT" \
        --binddn "cn=Directory Manager" \
        --pw     "$PW" \
        --basedn "dc=example,dc=com" \
        --users  "$USERS" \
        --groups "$NGROUPS" \
        --out    "$out" &
    CLIENT_PIDS+=($!)
}

# ── RSS snapshot helper ───────────────────────────────────────────────────────

rss_kb() {
    local pid_file="$STATEDIR/pid"
    [[ -s "$pid_file" ]] || { echo 0; return; }
    local pid
    pid="$(cat "$pid_file")"
    awk '/^VmRSS:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null || echo 0
}

rss_monitor_loop() {
    local log="$STATEDIR/rss.log"
    : > "$log"
    local t=0
    while true; do
        echo "$t $(rss_kb)" >> "$log"
        sleep 0.5
        t=$(( t + 1 ))
    done
}

# ── Spawn clients ─────────────────────────────────────────────────────────────

# Snapshot RSS after the priming scan, before any client load.
RSS_BEFORE=$(rss_kb)

echo "Starting clients (duration=${DURATION}s)..."
for i in $(seq 1 "$UPDATE_CLIENTS");  do start_client update-read      "$i"; done
for i in $(seq 1 "$SOURCE_READERS");  do start_client read-source      "$i"; done
for i in $(seq 1 "$COMPAT_READERS");  do start_client read-compat      "$i"; done
for i in $(seq 1 "$NSS_READERS");     do start_client read-nss-compat  "$i"; done

RSS_MONITOR_PID=
if [[ "$RSS_TRACK" -eq 1 ]]; then
    rss_monitor_loop &
    RSS_MONITOR_PID=$!
fi

sleep "$DURATION"

# Send SIGTERM to all clients and wait for clean exit.
for pid in "${CLIENT_PIDS[@]}"; do
    kill -s TERM "$pid" 2>/dev/null || true
done
for pid in "${CLIENT_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
done

# Snapshot RSS after clients have stopped.
RSS_AFTER=$(rss_kb)

if [[ -n "$RSS_MONITOR_PID" ]]; then
    kill "$RSS_MONITOR_PID" 2>/dev/null || true
    wait "$RSS_MONITOR_PID" 2>/dev/null || true
fi

# ── Collect and print results ─────────────────────────────────────────────────

# parse_stat FILE KEY   — extract a numeric value from a key=value result file
parse_stat() {
    local file="$1" key="$2"
    grep "^${key}=" "$file" 2>/dev/null | cut -d= -f2 | tr -d '[:space:]'
}

# aggregate_mode LABEL MODE COUNT   — sum ops/total_ns across all client files,
# print one results row
aggregate_mode() {
    local label="$1" mode="$2" count="$3"
    local total_ops=0 total_ns=0 min_ns=0 max_ns=0 first=1

    local i
    for i in $(seq 1 "$count"); do
        local f="$RESULTS_DIR/${mode}.${i}.out"
        [[ -f "$f" ]] || continue

        local ops ns_tot ns_min ns_max
        ops=$(parse_stat "$f" ops);       ops=${ops:-0}
        ns_tot=$(parse_stat "$f" total_ns); ns_tot=${ns_tot:-0}
        ns_min=$(parse_stat "$f" min_ns);  ns_min=${ns_min:-0}
        ns_max=$(parse_stat "$f" max_ns);  ns_max=${ns_max:-0}

        total_ops=$(( total_ops + ops ))
        total_ns=$(( total_ns + ns_tot ))
        if [[ $first -eq 1 || $ns_min -lt $min_ns ]]; then min_ns=$ns_min; fi
        if [[ $ns_max -gt $max_ns ]]; then max_ns=$ns_max; fi
        first=0
    done

    local ops_per_sec avg_ms min_ms max_ms
    ops_per_sec=0
    avg_ms="—"
    min_ms="—"
    max_ms="—"

    if [[ $total_ops -gt 0 ]]; then
        # Use python3 for floating-point arithmetic.
        read -r ops_per_sec avg_ms min_ms max_ms <<< "$(python3 - <<PYEOF
ops=$total_ops
total_ns=$total_ns
min_ns=$min_ns
max_ns=$max_ns
dur=$DURATION
ops_per_sec = ops / dur
avg_ns = total_ns / ops
print(f"{ops_per_sec:.0f}  {avg_ns/1e6:.2f}  {min_ns/1e6:.2f}  {max_ns/1e6:.2f}")
PYEOF
)"
    fi

    printf "%-16s  %-7s  %9d  %8s  %8s  %8s  %8s\n" \
        "$label" "$count" "$total_ops" "$ops_per_sec" \
        "$avg_ms" "$min_ms" "$max_ms"
}

echo ""
echo "=== Benchmark Results ========================================="
echo "Plugin:    $(basename "$PLUGIN_SO")"
echo "Duration:  ${DURATION} s"
echo "Dataset:   ${USERS} users  ${NGROUPS} groups  ${MEMBERS} members/group"
echo ""
printf "%-16s  %-7s  %9s  %8s  %8s  %8s  %8s\n" \
    "Mode" "Clients" "Ops" "Ops/sec" "Avg ms" "Min ms" "Max ms"
printf "%-16s  %-7s  %9s  %8s  %8s  %8s  %8s\n" \
    "----------------" "-------" "---------" "--------" "--------" "--------" "--------"

aggregate_mode "update-read"      "update-read"      "$UPDATE_CLIENTS"
aggregate_mode "read-source"      "read-source"      "$SOURCE_READERS"
aggregate_mode "read-compat"      "read-compat"      "$COMPAT_READERS"
aggregate_mode "read-nss-compat"  "read-nss-compat"  "$NSS_READERS"
echo "==============================================================="

# ── RSS report ────────────────────────────────────────────────────────────────

if [[ "$RSS_TRACK" -eq 1 || "$RSS_BEFORE" -gt 0 ]]; then
    echo ""
    echo "=== Memory (ns-slapd RSS) ====================================="

    RSS_PEAK=0
    RSS_MIN=$RSS_BEFORE
    if [[ -s "$STATEDIR/rss.log" ]]; then
        while read -r _t rss; do
            [[ -z "$rss" || "$rss" -eq 0 ]] && continue
            (( rss > RSS_PEAK )) && RSS_PEAK=$rss
            (( rss < RSS_MIN  )) && RSS_MIN=$rss
        done < "$STATEDIR/rss.log"
    fi
    [[ "$RSS_PEAK" -eq 0 ]] && RSS_PEAK=$RSS_AFTER

    python3 - <<PYEOF
before = $RSS_BEFORE
after  = $RSS_AFTER
peak   = $RSS_PEAK
print(f"  Before load (cache warm, no clients): {before/1024:.1f} MiB")
print(f"  Peak during run:                      {peak/1024:.1f} MiB")
print(f"  After clients stopped:                {after/1024:.1f} MiB")
print(f"  Growth under load (peak − before):    {(peak-before)/1024:.1f} MiB")
PYEOF
    echo "==============================================================="
fi

# ── Valgrind report ───────────────────────────────────────────────────────────

if [[ -n "$VALGRIND_TOOL" && -s "$STATEDIR/valgrind.log" ]]; then
    echo ""
    echo "=== Valgrind ($VALGRIND_TOOL) ================================="
    case "$VALGRIND_TOOL" in
        massif)
            echo "  Heap profile: $STATEDIR/massif.out"
            echo "  (run: ms_print $STATEDIR/massif.out | head -60)"
            ;;
        memcheck)
            tail -30 "$STATEDIR/valgrind.log"
            ;;
    esac
    echo "==============================================================="
fi
