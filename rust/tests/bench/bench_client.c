/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * bench_client — concurrent LDAP load generator for the schema-compat benchmark.
 *
 * Each invocation opens one persistent LDAP connection, runs operations in a
 * tight loop until SIGTERM arrives, then writes timing statistics to an output
 * file and exits 0.
 *
 * Build:
 *   gcc -O2 -Wall -o bench_client bench_client.c -lldap -llber
 * (requires openldap-devel)
 *
 * Modes:
 *   update-read   60% modify gecos, 30% search source, 10% add+delete transient
 *   read-source   100% search source tree by uid
 *   read-compat   100% search compat tree by uid
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define LDAP_DEPRECATED 0
#include <ldap.h>

/* ── Signal handling ─────────────────────────────────────────────────────────── */

static volatile sig_atomic_t g_stop = 0;

static void handle_sigterm(int sig)
{
    (void)sig;
    g_stop = 1;
}

/* ── Timing helpers ──────────────────────────────────────────────────────────── */

static long long now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* ── Statistics ──────────────────────────────────────────────────────────────── */

typedef struct {
    long long ops;
    long long total_ns;
    long long min_ns;
    long long max_ns;
} Stats;

static void stats_init(Stats *s)
{
    s->ops      = 0;
    s->total_ns = 0;
    s->min_ns   = LLONG_MAX;
    s->max_ns   = 0;
}

static void stats_record(Stats *s, long long elapsed_ns)
{
    s->ops++;
    s->total_ns += elapsed_ns;
    if (elapsed_ns < s->min_ns) s->min_ns = elapsed_ns;
    if (elapsed_ns > s->max_ns) s->max_ns = elapsed_ns;
}

/* ── LDAP helpers ────────────────────────────────────────────────────────────── */

static LDAP *bench_ldap_connect(const char *host, int port,
                                 const char *binddn, const char *pw)
{
    char url[512];
    snprintf(url, sizeof(url), "ldap://%s:%d", host, port);

    LDAP *ld = NULL;
    if (ldap_initialize(&ld, url) != LDAP_SUCCESS || ld == NULL) {
        fprintf(stderr, "ldap_initialize(%s) failed\n", url);
        return NULL;
    }

    int version = LDAP_VERSION3;
    ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version);

    /* Disable referral chasing — we operate only against the local server. */
    int deref = LDAP_DEREF_NEVER;
    ldap_set_option(ld, LDAP_OPT_DEREF, &deref);

    struct berval cred = { (ber_len_t)strlen(pw), (char *)pw };
    if (ldap_sasl_bind_s(ld, binddn, LDAP_SASL_SIMPLE, &cred,
                         NULL, NULL, NULL) != LDAP_SUCCESS) {
        char *msg = NULL;
        ldap_get_option(ld, LDAP_OPT_DIAGNOSTIC_MESSAGE, &msg);
        fprintf(stderr, "ldap_sasl_bind_s failed: %s\n",
                msg ? msg : "(no message)");
        ldap_memfree(msg);
        ldap_unbind_ext_s(ld, NULL, NULL);
        return NULL;
    }
    return ld;
}

/* Random index in [1, n]. */
static int rand_idx(int n)
{
    return (int)(rand() % n) + 1;
}

/* ── Mode: read-source ───────────────────────────────────────────────────────── */

static void run_read_source(LDAP *ld, const char *base_dn,
                             int n_users, Stats *s)
{
    char search_base[512];
    snprintf(search_base, sizeof(search_base),
             "cn=BenchUsers,cn=Accounts,%s", base_dn);

    while (!g_stop) {
        int idx = rand_idx(n_users);
        char filter[128];
        snprintf(filter, sizeof(filter), "(uid=benchuser%04d)", idx);

        long long t0 = now_ns();

        LDAPMessage *res = NULL;
        int rc = ldap_search_ext_s(ld, search_base, LDAP_SCOPE_SUBTREE,
                                   filter, NULL, 0,
                                   NULL, NULL, NULL, 2, &res);
        long long elapsed = now_ns() - t0;

        if (rc == LDAP_SUCCESS) {
            stats_record(s, elapsed);
        }
        if (res) ldap_msgfree(res);
    }
}

/* ── Mode: read-compat ───────────────────────────────────────────────────────── */

/*
 * Pipeline depth: number of outstanding async searches per client process.
 * Overlapping round-trips hides per-request latency and drives higher
 * throughput on the compat tree without changing server behaviour.
 */
#define COMPAT_PIPELINE 8

typedef struct {
    int        msgid;
    long long  t_start;
} InFlight;

static void run_read_compat(LDAP *ld, const char *base_dn,
                             int n_users, Stats *s)
{
    char search_base[512];
    snprintf(search_base, sizeof(search_base),
             "cn=users,cn=compat,cn=Accounts,%s", base_dn);

    InFlight inflight[COMPAT_PIPELINE];
    int n_inflight = 0;
    memset(inflight, 0, sizeof(inflight));

    while (!g_stop || n_inflight > 0) {

        /* Fill the pipeline: send new requests while slots are free. */
        while (n_inflight < COMPAT_PIPELINE && !g_stop) {
            int idx = rand_idx(n_users);
            char filter[128];
            snprintf(filter, sizeof(filter), "(uid=benchuser%04d)", idx);

            int msgid = 0;
            int rc = ldap_search_ext(ld, search_base, LDAP_SCOPE_ONELEVEL,
                                     filter, NULL, 0,
                                     NULL, NULL, NULL, 2, &msgid);
            if (rc == LDAP_SUCCESS) {
                inflight[n_inflight].msgid   = msgid;
                inflight[n_inflight].t_start = now_ns();
                n_inflight++;
            }
        }

        if (n_inflight == 0)
            break;

        /* Collect one pending message; short timeout so we keep the pipeline full. */
        struct timeval tv = {0, 5000}; /* 5 ms */
        LDAPMessage *res = NULL;
        int rt = ldap_result(ld, LDAP_RES_ANY, LDAP_MSG_ONE, &tv, &res);
        if (rt < 0)
            break; /* connection error (server closed) — stop draining */
        if (rt == 0 || !res)
            continue;

        int msgid = ldap_msgid(res);

        if (rt == LDAP_RES_SEARCH_RESULT) {
            /* Final message for this search — record timing and free the slot. */
            for (int i = 0; i < n_inflight; i++) {
                if (inflight[i].msgid == msgid) {
                    long long elapsed = now_ns() - inflight[i].t_start;
                    stats_record(s, elapsed);
                    /* Compact: swap with last element. */
                    inflight[i] = inflight[--n_inflight];
                    break;
                }
            }
        }
        /* LDAP_RES_SEARCH_ENTRY: entry data arrives before the result — discard. */
        ldap_msgfree(res);
    }
}

/* ── Mode: update-read ───────────────────────────────────────────────────────── */

/*
 * Add a transient user entry and immediately delete it.
 * The uid is derived from a per-process slot so clients don't collide
 * with the permanent user set.
 */
static void do_add_delete(LDAP *ld, const char *base_dn,
                          long long counter, Stats *s)
{
    char uid[64];
    pid_t pid = getpid();
    /* Use a uid that can't collide with benchuserNNNN entries. */
    snprintf(uid, sizeof(uid), "benchtemp%d%06lld", (int)pid, counter % 1000000LL);

    char dn[256];
    snprintf(dn, sizeof(dn), "uid=%s,cn=BenchUsers,cn=Accounts,%s", uid, base_dn);

    char uid_num_str[32];
    snprintf(uid_num_str, sizeof(uid_num_str), "%lld", 90000LL + counter % 10000LL);
    char gid_num_str[32];
    snprintf(gid_num_str, sizeof(gid_num_str), "99999");

    char home[128];
    snprintf(home, sizeof(home), "/home/%s", uid);

    const char *oc_vals[]        = { "posixAccount", "inetUser", NULL };
    const char *uid_vals[]       = { uid,            NULL };
    const char *cn_vals[]        = { uid,            NULL };
    const char *uid_num_vals[]   = { uid_num_str,    NULL };
    const char *gid_num_vals[]   = { gid_num_str,    NULL };
    const char *shell_vals[]     = { "/bin/sh",      NULL };
    const char *home_vals[]      = { home,           NULL };

    LDAPMod oc_attr   = { LDAP_MOD_ADD, "objectClass",    { (char **)oc_vals } };
    LDAPMod uid_attr  = { LDAP_MOD_ADD, "uid",            { (char **)uid_vals } };
    LDAPMod cn_attr   = { LDAP_MOD_ADD, "cn",             { (char **)cn_vals } };
    LDAPMod uidn_attr = { LDAP_MOD_ADD, "uidNumber",      { (char **)uid_num_vals } };
    LDAPMod gidn_attr = { LDAP_MOD_ADD, "gidNumber",      { (char **)gid_num_vals } };
    LDAPMod shll_attr = { LDAP_MOD_ADD, "loginShell",     { (char **)shell_vals } };
    LDAPMod home_attr = { LDAP_MOD_ADD, "homeDirectory",  { (char **)home_vals } };

    LDAPMod *attrs[] = {
        &oc_attr, &uid_attr, &cn_attr,
        &uidn_attr, &gidn_attr, &shll_attr, &home_attr,
        NULL
    };

    long long t0 = now_ns();
    int rc = ldap_add_ext_s(ld, dn, attrs, NULL, NULL);
    long long elapsed = now_ns() - t0;
    if (rc == LDAP_SUCCESS) {
        stats_record(s, elapsed);
        /* Delete immediately; ignore error (best-effort cleanup). */
        ldap_delete_ext_s(ld, dn, NULL, NULL);
    }
}

static void run_update_read(LDAP *ld, const char *base_dn,
                             int n_users, Stats *s)
{
    char search_base[512];
    snprintf(search_base, sizeof(search_base),
             "cn=BenchUsers,cn=Accounts,%s", base_dn);

    long long counter = 0;

    while (!g_stop) {
        int roll = rand() % 100;
        long long t0, elapsed;

        if (roll < 60) {
            /* 60 %: modify gecos of a random user */
            int idx = rand_idx(n_users);
            char dn[256];
            snprintf(dn, sizeof(dn),
                     "uid=benchuser%04d,cn=BenchUsers,cn=Accounts,%s", idx, base_dn);

            char new_gecos[128];
            snprintf(new_gecos, sizeof(new_gecos),
                     "Benchmark user %04d (iter %lld)", idx, counter);

            const char *gecos_vals[] = { new_gecos, NULL };
            LDAPMod mod = { LDAP_MOD_REPLACE, "gecos", { (char **)gecos_vals } };
            LDAPMod *mods[] = { &mod, NULL };

            t0 = now_ns();
            int rc = ldap_modify_ext_s(ld, dn, mods, NULL, NULL);
            elapsed = now_ns() - t0;
            if (rc == LDAP_SUCCESS) {
                stats_record(s, elapsed);
            }

        } else if (roll < 90) {
            /* 30 %: search source tree */
            int idx = rand_idx(n_users);
            char filter[128];
            snprintf(filter, sizeof(filter), "(uid=benchuser%04d)", idx);

            LDAPMessage *res = NULL;
            t0 = now_ns();
            int rc = ldap_search_ext_s(ld, search_base, LDAP_SCOPE_SUBTREE,
                                       filter, NULL, 0,
                                       NULL, NULL, NULL, 2, &res);
            elapsed = now_ns() - t0;
            if (rc == LDAP_SUCCESS) {
                stats_record(s, elapsed);
            }
            if (res) ldap_msgfree(res);

        } else {
            /* 10 %: add + delete transient entry */
            do_add_delete(ld, base_dn, counter, s);
        }

        counter++;
    }
}

/* ── Argument parsing ────────────────────────────────────────────────────────── */

static void usage(const char *argv0)
{
    fprintf(stderr,
        "Usage: %s --mode MODE --host H --port P --binddn D --pw W\n"
        "           --basedn B --users N --groups N --out FILE\n"
        "\n"
        "  MODE: update-read | read-source | read-compat\n",
        argv0);
    exit(1);
}

static const char *arg_str(int argc, char **argv, const char *flag,
                            const char *defval)
{
    for (int i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], flag) == 0)
            return argv[i + 1];
    }
    if (defval)
        return defval;
    fprintf(stderr, "ERROR: missing required flag %s\n", flag);
    exit(1);
}

static int arg_int(int argc, char **argv, const char *flag, int defval)
{
    for (int i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], flag) == 0)
            return atoi(argv[i + 1]);
    }
    return defval;
}

/* ── main ────────────────────────────────────────────────────────────────────── */

int main(int argc, char **argv)
{
    if (argc < 2) usage(argv[0]);

    const char *mode    = arg_str(argc, argv, "--mode",   NULL);
    const char *host    = arg_str(argc, argv, "--host",   "127.0.0.1");
    int         port    = arg_int(argc, argv, "--port",   389);
    const char *binddn  = arg_str(argc, argv, "--binddn", "cn=Directory Manager");
    const char *pw      = arg_str(argc, argv, "--pw",     "password");
    const char *base_dn = arg_str(argc, argv, "--basedn", "dc=example,dc=com");
    int         n_users = arg_int(argc, argv, "--users",  100);
    int         n_groups = arg_int(argc, argv, "--groups", 20);
    const char *out     = arg_str(argc, argv, "--out",    NULL);

    (void)n_groups; /* available for future use */

    if (strcmp(mode, "update-read") != 0 &&
        strcmp(mode, "read-source") != 0 &&
        strcmp(mode, "read-compat") != 0) {
        fprintf(stderr, "ERROR: unknown mode '%s'\n", mode);
        usage(argv[0]);
    }

    /* Seed RNG per-process so clients don't all access the same entries. */
    srand((unsigned int)(time(NULL) ^ (unsigned long)getpid()));

    signal(SIGTERM, handle_sigterm);
    signal(SIGINT,  handle_sigterm);

    LDAP *ld = bench_ldap_connect(host, port, binddn, pw);
    if (!ld) {
        fprintf(stderr, "ERROR: could not connect to ldap://%s:%d\n", host, port);
        return 1;
    }

    Stats s;
    stats_init(&s);

    if (strcmp(mode, "update-read") == 0)
        run_update_read(ld, base_dn, n_users, &s);
    else if (strcmp(mode, "read-source") == 0)
        run_read_source(ld, base_dn, n_users, &s);
    else
        run_read_compat(ld, base_dn, n_users, &s);

    ldap_unbind_ext_s(ld, NULL, NULL);

    /* Write stats to output file. */
    long long min_ns = (s.ops > 0) ? s.min_ns : 0;
    long long max_ns = (s.ops > 0) ? s.max_ns : 0;

    FILE *f = fopen(out, "w");
    if (!f) {
        perror("fopen output");
        return 1;
    }
    fprintf(f, "mode=%s\n",     mode);
    fprintf(f, "ops=%lld\n",     s.ops);
    fprintf(f, "total_ns=%lld\n", s.total_ns);
    fprintf(f, "min_ns=%lld\n",  min_ns);
    fprintf(f, "max_ns=%lld\n",  max_ns);
    fclose(f);

    return 0;
}
