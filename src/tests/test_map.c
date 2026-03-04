/*
 * Standalone unit tests for src/map.c
 *
 * Build and run:
 *   cd src/tests && make check
 *
 * The test uses no external test framework – each test function records
 * pass/fail through the EXPECT_* macros and the final tally is printed at
 * the end.  The process exits with a non-zero status if any test failed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

/* Our stub header stands in for the real slapi-plugin.h. */
#include "slapi-plugin.h"

/* The module under test. */
#include "../map.h"

/* Monitor constants (MAP_RLOCK_HELD, MAP_WLOCK_HELD, MAP_RWLOCK_FREE, etc.)
 * and get/set_plugin_monitor_status/count declarations. */
#include "../back-shr.h"

/* =========================================================================
 * Minimal test framework
 * ========================================================================= */

static int g_tests_run    = 0;
static int g_tests_failed = 0;
static const char *g_current_test = "(none)";

static void
test_begin(const char *name)
{
	g_current_test = name;
	printf("  %-60s", name);
	fflush(stdout);
}

static void
test_pass(void)
{
	g_tests_run++;
	printf("PASS\n");
}

static void
test_fail(const char *file, int line, const char *expr)
{
	g_tests_run++;
	g_tests_failed++;
	printf("FAIL\n");
	fprintf(stderr, "    FAILED %s:%d  %s\n", file, line, expr);
}

#define EXPECT_TRUE(expr) \
	do { \
		if (!(expr)) { \
			test_fail(__FILE__, __LINE__, #expr " expected TRUE"); \
			return; \
		} \
	} while (0)

#define EXPECT_FALSE(expr) \
	do { \
		if ((expr)) { \
			test_fail(__FILE__, __LINE__, #expr " expected FALSE"); \
			return; \
		} \
	} while (0)

#define EXPECT_EQ(a, b) \
	do { \
		if ((a) != (b)) { \
			test_fail(__FILE__, __LINE__, #a " == " #b); \
			return; \
		} \
	} while (0)

#define EXPECT_STREQ(a, b) \
	do { \
		if (strcmp((a), (b)) != 0) { \
			test_fail(__FILE__, __LINE__, #a " == " #b); \
			fprintf(stderr, "      got \"%s\", want \"%s\"\n", \
				(a), (b)); \
			return; \
		} \
	} while (0)

#define PASS() test_pass(); return

/* Convenience: each test function calls PASS() on success, or the first
 * failing EXPECT_* macro prints FAIL and returns early.
 *
 * Counting note: g_tests_run is incremented exactly once per test function,
 * either by test_fail() on the first failing assertion or by test_pass() at
 * PASS().  Only the first failing assertion within a test is reported; any
 * subsequent assertions in that function are never reached. */

/* =========================================================================
 * Shared state
 * ========================================================================= */

static struct plugin_state *STATE = NULL; /* map.c ignores it; NULL is fine */

/* Constants for the primary domain/map used in most tests. */
#define DOMAIN   "example.com"
#define MAP_NAME "passwd.byname"

/* =========================================================================
 * Helper: register a map and add a single-key entry.
 * key_lengths / value_lengths may be NULL (map.c calls strlen() in that case)
 * ========================================================================= */
static void
add_entry(const char *domain, const char *map,
	  const char *id, const char *key, const char *value)
{
	char *keys[2]   = { (char *)key,   NULL };
	char *values[2] = { (char *)value, NULL };
	map_data_set_entry(STATE, domain, map, id,
			   NULL, keys, NULL, values,
			   NULL, NULL);
}

/* Helper: add an entry with two keys. */
static void
add_entry2(const char *domain, const char *map,
	   const char *id,
	   const char *key1, const char *key2,
	   const char *value)
{
	char *keys[3]   = { (char *)key1, (char *)key2, NULL };
	char *values[2] = { (char *)value, NULL };
	map_data_set_entry(STATE, domain, map, id,
			   NULL, keys, NULL, values,
			   NULL, NULL);
}

/* =========================================================================
 * 1. Lifecycle
 * ========================================================================= */

static void
test_init_done(void)
{
	test_begin("init then done succeeds");
	/* map_init was already called in main(); test done + re-init cycle. */
	map_done(STATE);
	EXPECT_EQ(map_init(NULL, STATE), 0); /* re-init after done */
	PASS();
}

/* =========================================================================
 * 2. Domain and map registration
 * ========================================================================= */

static void
test_supports_nonexistent_domain(void)
{
	bool_t supported;
	test_begin("supports_domain: missing domain → supported=FALSE");
	EXPECT_TRUE(map_supports_domain(STATE, "no-such.domain", &supported));
	EXPECT_FALSE(supported);
	PASS();
}

static void
test_supports_nonexistent_map(void)
{
	bool_t supported, secure;
	test_begin("supports_map: missing map → supported=FALSE");
	EXPECT_TRUE(map_supports_map(STATE, DOMAIN, "no-such-map",
				     &supported, &secure));
	EXPECT_FALSE(supported);
	PASS();
}

static void
test_register_map(void)
{
	bool_t supported, secure;
	test_begin("set_map: domain and map become visible");
	map_data_set_map(STATE, DOMAIN, MAP_NAME, FALSE, NULL, NULL);
	EXPECT_TRUE(map_supports_domain(STATE, DOMAIN, &supported));
	EXPECT_TRUE(supported);
	EXPECT_TRUE(map_supports_map(STATE, DOMAIN, MAP_NAME,
				     &supported, &secure));
	EXPECT_TRUE(supported);
	PASS();
}

static void
test_register_map_secure(void)
{
	bool_t supported, secure;
	test_begin("set_map: secure flag is stored");
	map_data_set_map(STATE, DOMAIN, "shadow.byname", TRUE, NULL, NULL);
	EXPECT_TRUE(map_supports_map(STATE, DOMAIN, "shadow.byname",
				     &supported, &secure));
	EXPECT_TRUE(secure);
	PASS();
}

static void
test_unset_map(void)
{
	bool_t supported, secure;
	test_begin("unset_map: map is removed");
	map_data_set_map(STATE, DOMAIN, "temp.map", FALSE, NULL, NULL);
	map_data_unset_map(STATE, DOMAIN, "temp.map");
	EXPECT_TRUE(map_supports_map(STATE, DOMAIN, "temp.map",
				     &supported, &secure));
	EXPECT_FALSE(supported);
	PASS();
}

/* =========================================================================
 * 3. Entry CRUD – single key
 * ========================================================================= */

static void
test_set_and_match(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;
	const char *key = "alice";

	test_begin("set_entry + match: entry is found by key");
	add_entry(DOMAIN, MAP_NAME, "uid=alice", key, "alice:x:1000:1000::/home/alice:/bin/bash");
	EXPECT_TRUE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			      strlen(key), key, &vlen, &value, &id, &bdata));
	EXPECT_STREQ(value, "alice:x:1000:1000::/home/alice:/bin/bash");
	EXPECT_STREQ(id, "uid=alice");
	PASS();
}

static void
test_match_nonexistent_key(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;
	const char *key = "nobody-at-all";

	test_begin("match: missing key returns FALSE");
	EXPECT_FALSE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			       strlen(key), key, &vlen, &value, &id, &bdata));
	PASS();
}

static void
test_match_nonexistent_domain(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;
	const char *key = "alice";

	test_begin("match: missing domain returns FALSE");
	EXPECT_FALSE(map_match(STATE, "no.such.domain", MAP_NAME, &secure,
			       strlen(key), key, &vlen, &value, &id, &bdata));
	PASS();
}

static void
test_check_entry_exists(void)
{
	test_begin("check_entry: present entry returns TRUE");
	EXPECT_TRUE(map_data_check_entry(STATE, DOMAIN, MAP_NAME, "uid=alice"));
	PASS();
}

static void
test_check_entry_missing(void)
{
	test_begin("check_entry: absent entry returns FALSE");
	EXPECT_FALSE(map_data_check_entry(STATE, DOMAIN, MAP_NAME, "uid=ghost"));
	PASS();
}

static void
test_unset_entry(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;
	const char *key = "bob";

	test_begin("unset_entry: removed entry is no longer found");
	add_entry(DOMAIN, MAP_NAME, "uid=bob", key, "bob:x:1001:1001::/home/bob:/bin/sh");
	EXPECT_TRUE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			      strlen(key), key, &vlen, &value, &id, &bdata));
	map_data_unset_entry(STATE, DOMAIN, MAP_NAME, "uid=bob");
	EXPECT_FALSE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			       strlen(key), key, &vlen, &value, &id, &bdata));
	EXPECT_FALSE(map_data_check_entry(STATE, DOMAIN, MAP_NAME, "uid=bob"));
	PASS();
}

static void
test_unset_entry_nonexistent(void)
{
	test_begin("unset_entry: removing absent entry is a no-op");
	map_data_unset_entry(STATE, DOMAIN, MAP_NAME, "uid=nobody");
	/* no crash, map still intact */
	EXPECT_TRUE(map_data_check_entry(STATE, DOMAIN, MAP_NAME, "uid=alice"));
	PASS();
}

static void
test_unset_entry_nonexistent_map(void)
{
	test_begin("unset_entry: absent map is a no-op (no crash)");
	map_data_unset_entry(STATE, DOMAIN, "no-such-map", "uid=alice");
	PASS();
}

/* =========================================================================
 * 4. Entry update (set existing ID)
 * ========================================================================= */

static void
test_update_entry(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;
	const char *old_key = "charlie";
	const char *new_key = "charlie-new";

	test_begin("set_entry: updating existing ID replaces key and value");
	add_entry(DOMAIN, MAP_NAME, "uid=charlie", old_key, "old-value");
	add_entry(DOMAIN, MAP_NAME, "uid=charlie", new_key, "new-value");

	/* Old key must be gone */
	EXPECT_FALSE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			       strlen(old_key), old_key, &vlen, &value,
			       &id, &bdata));
	/* New key must be present */
	EXPECT_TRUE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			      strlen(new_key), new_key, &vlen, &value,
			      &id, &bdata));
	EXPECT_STREQ(value, "new-value");
	PASS();
}

/* =========================================================================
 * 5. Multi-key entries
 * ========================================================================= */

static void
test_multikey_entry(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;

	test_begin("multi-key entry: found by either key");
	add_entry2(DOMAIN, MAP_NAME, "uid=dave", "dave", "dave.smith", "dave-value");

	EXPECT_TRUE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			      4, "dave", &vlen, &value, &id, &bdata));
	EXPECT_STREQ(id, "uid=dave");

	EXPECT_TRUE(map_match(STATE, DOMAIN, MAP_NAME, &secure,
			      10, "dave.smith", &vlen, &value, &id, &bdata));
	EXPECT_STREQ(id, "uid=dave");
	PASS();
}

/* =========================================================================
 * 6. Iteration: map_first / map_next
 * ========================================================================= */

static void
test_first_on_empty_map(void)
{
	bool_t secure;
	unsigned int klen, vlen;
	char *key, *value;
	const char *id;
	int key_index;

	test_begin("map_first: empty map returns FALSE");
	map_data_set_map(STATE, DOMAIN, "empty.map", FALSE, NULL, NULL);
	EXPECT_FALSE(map_first(STATE, DOMAIN, "empty.map", &secure,
			       &klen, &key, &vlen, &value, &id, &key_index));
	PASS();
}

static void
test_first_and_next(void)
{
	bool_t secure;
	unsigned int klen, vlen;
	char *key = NULL, *value = NULL;
	char *nkey = NULL, *nvalue = NULL;
	const char *id;
	int key_index;

	test_begin("map_first + map_next: can walk multiple entries");

	/* Use a dedicated map so the iteration count is deterministic. */
	map_data_set_map(STATE, DOMAIN, "iter.map", FALSE, NULL, NULL);
	add_entry(DOMAIN, "iter.map", "uid=e1", "key1", "val1");
	add_entry(DOMAIN, "iter.map", "uid=e2", "key2", "val2");
	add_entry(DOMAIN, "iter.map", "uid=e3", "key3", "val3");

	/* Entries are prepended, so the traversal order is the reverse of
	 * insertion: e3 → e2 → e1. */

	/* First entry: uid=e3 / key3 / val3. */
	EXPECT_TRUE(map_first(STATE, DOMAIN, "iter.map", &secure,
			      &klen, &key, &vlen, &value, &id, &key_index));
	EXPECT_STREQ(key,   "key3");
	EXPECT_STREQ(value, "val3");
	EXPECT_STREQ(id,    "uid=e3");

	/* Second entry: uid=e2 / key2 / val2. */
	EXPECT_TRUE(map_next(STATE, DOMAIN, "iter.map", &secure,
			     klen, key, &klen, &nkey, &vlen, &nvalue));
	EXPECT_STREQ(nkey,   "key2");
	EXPECT_STREQ(nvalue, "val2");

	/* Third entry: uid=e1 / key1 / val1. */
	EXPECT_TRUE(map_next(STATE, DOMAIN, "iter.map", &secure,
			     klen, nkey, &klen, &key, &vlen, &value));
	EXPECT_STREQ(key,   "key1");
	EXPECT_STREQ(value, "val1");

	/* One more step should exhaust the list. */
	EXPECT_FALSE(map_next(STATE, DOMAIN, "iter.map", &secure,
			      klen, key, &klen, &nkey, &vlen, &nvalue));
	PASS();
}

static void
test_next_nonexistent_key(void)
{
	bool_t secure;
	unsigned int klen, vlen;
	char *key = NULL, *value = NULL;

	test_begin("map_next: key not in map returns FALSE");
	EXPECT_FALSE(map_next(STATE, DOMAIN, MAP_NAME, &secure,
			      7, "no-such", &klen, &key, &vlen, &value));
	PASS();
}

static void
test_map_next_id(void)
{
	bool_t secure;
	unsigned int klen, vlen;
	char *key = NULL, *value = NULL;
	const char *id;
	int key_index;

	test_begin("map_next_id: walks by linked-list order; advances through multi-key entry");

	/* Use a dedicated map with known insertion order.  Entries are
	 * prepended so the list is i2mk → i1 after both inserts. */
	map_data_set_map(STATE, DOMAIN, "id.map", FALSE, NULL, NULL);
	add_entry(DOMAIN,  "id.map", "uid=i1",   "ikey1", "ival1");
	add_entry2(DOMAIN, "id.map", "uid=i2mk", "ika",   "ikb", "ivab");

	/* Advance past i2mk key 0: still the same entry, reaches key 1. */
	EXPECT_TRUE(map_next_id(STATE, DOMAIN, "id.map", &secure,
				"uid=i2mk", 0,
				&klen, &key, &vlen, &value,
				&id, &key_index));
	EXPECT_STREQ(id,    "uid=i2mk");
	EXPECT_STREQ(key,   "ikb");
	EXPECT_EQ(key_index, 1);

	/* Advance past i2mk key 1: crosses entry boundary to i1. */
	EXPECT_TRUE(map_next_id(STATE, DOMAIN, "id.map", &secure,
				"uid=i2mk", 1,
				&klen, &key, &vlen, &value,
				&id, &key_index));
	EXPECT_STREQ(id,    "uid=i1");
	EXPECT_STREQ(key,   "ikey1");
	EXPECT_STREQ(value, "ival1");
	EXPECT_EQ(key_index, 0);

	/* Advance past i1 key 0: list is exhausted. */
	EXPECT_FALSE(map_next_id(STATE, DOMAIN, "id.map", &secure,
				 "uid=i1", 0,
				 &klen, &key, &vlen, &value,
				 &id, &key_index));

	/* Unknown prev_id returns FALSE. */
	EXPECT_FALSE(map_next_id(STATE, DOMAIN, "id.map", &secure,
				 "uid=bogus", 0,
				 &klen, &key, &vlen, &value,
				 &id, &key_index));
	PASS();
}

/* =========================================================================
 * 7. Iteration callbacks
 * ========================================================================= */

static int foreach_entry_count;

static bool_t
count_entry_cb(const char *domain, const char *map, bool_t secure,
	       const char *key, unsigned int key_len,
	       const char *value, unsigned int value_len,
	       const char *id, int key_index,
	       void *backend_data, void *cbdata)
{
	(void)domain; (void)map; (void)secure;
	(void)key; (void)key_len;
	(void)value; (void)value_len;
	(void)id; (void)key_index; (void)backend_data; (void)cbdata;
	foreach_entry_count++;
	return TRUE;
}

static void
test_foreach_entry_id(void)
{
	test_begin("foreach_entry_id: callback called for matching ID");
	foreach_entry_count = 0;
	map_data_foreach_entry_id(STATE, DOMAIN, MAP_NAME, "uid=alice",
				  count_entry_cb, NULL);
	EXPECT_TRUE(foreach_entry_count >= 1);
	PASS();
}

static void
test_foreach_entry_id_missing(void)
{
	test_begin("foreach_entry_id: no callback for absent ID");
	foreach_entry_count = 0;
	map_data_foreach_entry_id(STATE, DOMAIN, MAP_NAME, "uid=ghost",
				  count_entry_cb, NULL);
	EXPECT_EQ(foreach_entry_count, 0);
	PASS();
}

static int foreach_domain_count;

static bool_t
count_domain_cb(const char *domain, void *cbdata)
{
	(void)domain; (void)cbdata;
	foreach_domain_count++;
	return TRUE;
}

static void
test_foreach_domain(void)
{
	test_begin("foreach_domain: callback called for each domain");
	foreach_domain_count = 0;
	map_data_foreach_domain(STATE, count_domain_cb, NULL);
	EXPECT_TRUE(foreach_domain_count >= 1);
	PASS();
}

static int foreach_map_count;

static bool_t
count_map_cb(const char *domain, const char *map, bool_t secure,
	     void *backend_data, void *cbdata)
{
	(void)domain; (void)map; (void)secure;
	(void)backend_data; (void)cbdata;
	foreach_map_count++;
	return TRUE;
}

static void
test_foreach_map(void)
{
	test_begin("foreach_map: callback called for each map in domain");
	foreach_map_count = 0;
	map_data_foreach_map(STATE, DOMAIN, count_map_cb, NULL);
	EXPECT_TRUE(foreach_map_count >= 1);
	PASS();
}

/* =========================================================================
 * 8. Size tracking
 * ========================================================================= */

static void
test_map_size(void)
{
	int size_before, size_after;

	test_begin("get_map_size: size increases on add, decreases on remove");
	map_data_set_map(STATE, DOMAIN, "size.map", FALSE, NULL, NULL);
	size_before = map_data_get_map_size(STATE, DOMAIN, "size.map");

	add_entry(DOMAIN, "size.map", "uid=s1", "s1", "v1");
	add_entry(DOMAIN, "size.map", "uid=s2", "s2", "v2");
	size_after = map_data_get_map_size(STATE, DOMAIN, "size.map");
	EXPECT_EQ(size_after, size_before + 2);

	map_data_unset_entry(STATE, DOMAIN, "size.map", "uid=s1");
	EXPECT_EQ(map_data_get_map_size(STATE, DOMAIN, "size.map"),
		  size_before + 1);
	PASS();
}

static void
test_map_size_nonexistent(void)
{
	test_begin("get_map_size: nonexistent map returns 0");
	EXPECT_EQ(map_data_get_map_size(STATE, DOMAIN, "no-such-map"), 0);
	PASS();
}

/* =========================================================================
 * 9. clear_map
 * ========================================================================= */

static void
test_clear_map(void)
{
	bool_t supported, secure;

	test_begin("clear_map: all entries removed, map still registered");
	map_data_set_map(STATE, DOMAIN, "clear.map", FALSE, NULL, NULL);
	add_entry(DOMAIN, "clear.map", "uid=c1", "c1", "v1");
	add_entry(DOMAIN, "clear.map", "uid=c2", "c2", "v2");

	map_data_clear_map(STATE, DOMAIN, "clear.map");

	/* Map itself still present */
	EXPECT_TRUE(map_supports_map(STATE, DOMAIN, "clear.map",
				     &supported, &secure));
	/* But entries are gone */
	EXPECT_EQ(map_data_get_map_size(STATE, DOMAIN, "clear.map"), 0);
	EXPECT_FALSE(map_data_check_entry(STATE, DOMAIN, "clear.map", "uid=c1"));
	PASS();
}

/* =========================================================================
 * 10. Multiple domains
 * ========================================================================= */

#define DOMAIN2  "other.org"

static void
test_multiple_domains(void)
{
	bool_t secure;
	bool_t found;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;

	test_begin("multiple domains: entries are isolated between domains");
	map_data_set_map(STATE, DOMAIN2, MAP_NAME, FALSE, NULL, NULL);
	add_entry(DOMAIN2, MAP_NAME, "uid=frank", "frank", "frank-value");

	/* Entry in DOMAIN2 is found there */
	found = map_match(STATE, DOMAIN2, MAP_NAME, &secure,
			  5, "frank", &vlen, &value, &id, &bdata);
	EXPECT_TRUE(found);
	EXPECT_STREQ(value, "frank-value");

	/* Entry 'frank' must not leak into DOMAIN */
	found = map_match(STATE, DOMAIN, MAP_NAME, &secure,
			  5, "frank", &vlen, &value, &id, &bdata);
	EXPECT_FALSE(found);

	/* Both domains are enumerated by foreach_domain */
	foreach_domain_count = 0;
	map_data_foreach_domain(STATE, count_domain_cb, NULL);
	EXPECT_TRUE(foreach_domain_count >= 2);
	PASS();
}

/* =========================================================================
 * 11. Backend data pointer and free callback
 * ========================================================================= */

static int backend_free_called = 0;

static void
free_backend(void *p)
{
	(void)p;
	backend_free_called++;
}

static void
test_backend_data_freed_on_unset(void)
{
	char dummy_data[4];

	test_begin("backend_data: free callback called on unset_entry");
	backend_free_called = 0;
	map_data_set_map(STATE, DOMAIN, "bdata.map", FALSE, NULL, NULL);

	char *keys[2]   = { "bkey", NULL };
	char *values[2] = { "bval", NULL };
	map_data_set_entry(STATE, DOMAIN, "bdata.map", "uid=b1",
			   NULL, keys, NULL, values,
			   dummy_data, free_backend);

	map_data_unset_entry(STATE, DOMAIN, "bdata.map", "uid=b1");
	EXPECT_EQ(backend_free_called, 1);
	PASS();
}

static void
test_backend_data_freed_on_update(void)
{
	char dummy_old[4], dummy_new[4];

	test_begin("backend_data: free callback called when entry is updated");
	backend_free_called = 0;
	map_data_set_map(STATE, DOMAIN, "bdata2.map", FALSE, NULL, NULL);

	char *keys[2]   = { "bk", NULL };
	char *values[2] = { "bv", NULL };
	map_data_set_entry(STATE, DOMAIN, "bdata2.map", "uid=b2",
			   NULL, keys, NULL, values,
			   dummy_old, free_backend);

	char *keys2[2]   = { "bk2", NULL };
	char *values2[2] = { "bv2", NULL };
	map_data_set_entry(STATE, DOMAIN, "bdata2.map", "uid=b2",
			   NULL, keys2, NULL, values2,
			   dummy_new, free_backend);

	EXPECT_EQ(backend_free_called, 1); /* old backend_data freed on update */
	PASS();
}

/* =========================================================================
 * 12. Secure-map flag
 * ========================================================================= */

static void
test_match_secure_flag(void)
{
	bool_t secure;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;

	test_begin("match: secure flag returned correctly");
	/* DOMAIN/shadow.byname was registered secure in test_register_map_secure */
	add_entry(DOMAIN, "shadow.byname", "uid=shadow1", "shadow1", "shadow-val");
	EXPECT_TRUE(map_match(STATE, DOMAIN, "shadow.byname", &secure,
			      7, "shadow1", &vlen, &value, &id, &bdata));
	EXPECT_TRUE(secure);
	PASS();
}

/* =========================================================================
 * 13. Bulk: 12 maps × 200 entries each
 *
 * All bulk tests run against BULK_DOMAIN so they do not disturb the primary
 * DOMAIN used by the earlier tests.  They execute sequentially; later
 * sub-tests rely on state left by earlier ones (e.g. total-size is computed
 * after populate + update + unset-half + clear have all run).
 * ========================================================================= */

#define BULK_DOMAIN    "bulk.example.com"
#define BULK_N_MAPS    12
#define BULK_N_ENTRIES 200

/* Terse local helpers – only used within this section. */

/* Key:     "user-MM-EEE"        e.g. "user-07-123" */
static void bkey(char *buf, int m, int e)
{ snprintf(buf, 32, "user-%02d-%03d", m, e); }

/* Entry ID: "uid=user-MM-EEE" */
static void bid(char *buf, int m, int e)
{ snprintf(buf, 32, "uid=user-%02d-%03d", m, e); }

/* Original value (passwd-style) */
static void bval(char *buf, int m, int e)
{ snprintf(buf, 128, "user-%02d-%03d:x:%d:%d:Bulk User:/home/user-%02d-%03d:/bin/sh",
           m, e, 2000 + e, 2000 + m, m, e); }

/* Updated value – distinct "UPDATED:" prefix so it cannot be confused with bval */
static void bval_upd(char *buf, int m, int e)
{ snprintf(buf, 128, "UPDATED:user-%02d-%03d:x:%d:%d:/home/user-%02d-%03d:/bin/sh",
           m, e, 2000 + e, 2000 + m, m, e); }

/* Map name: "bulk.map.MM" */
static void bmap(char *buf, int m)
{ snprintf(buf, 32, "bulk.map.%02d", m); }

/*
 * 13a. Register all 12 maps and populate each with BULK_N_ENTRIES entries.
 *      Verify the size of every map immediately after loading.
 */
static void
test_bulk_populate(void)
{
	int m, e;
	char key[32], id[32], val[128], mapname[32];

	test_begin("bulk: populate 12 maps x 200 entries each");

	for (m = 0; m < BULK_N_MAPS; m++) {
		bmap(mapname, m);
		map_data_set_map(STATE, BULK_DOMAIN, mapname, FALSE, NULL, NULL);
		for (e = 0; e < BULK_N_ENTRIES; e++) {
			bkey(key, m, e);
			bid(id, m, e);
			bval(val, m, e);
			add_entry(BULK_DOMAIN, mapname, id, key, val);
		}
		EXPECT_EQ(map_data_get_map_size(STATE, BULK_DOMAIN, mapname),
		          BULK_N_ENTRIES);
	}
	PASS();
}

/*
 * 13b. Spot-check a handful of entries across all 12 maps.
 *      Verifies both value content and the ID round-trip.
 */
static void
test_bulk_spot_lookup(void)
{
	static const int spots[] = { 0, 1, 50, 99, 100, 150, 198, 199 };
	int m, s;
	bool_t secure;
	unsigned int vlen;
	const char *value, *id_out;
	void *bdata;
	char key[32], id[32], val[128], mapname[32];

	test_begin("bulk: spot-check key lookup across all 12 maps");

	for (m = 0; m < BULK_N_MAPS; m++) {
		bmap(mapname, m);
		for (s = 0; s < (int)(sizeof(spots) / sizeof(spots[0])); s++) {
			int e = spots[s];
			bkey(key, m, e);
			bid(id, m, e);
			bval(val, m, e);
			EXPECT_TRUE(map_match(STATE, BULK_DOMAIN, mapname, &secure,
			                      strlen(key), key,
			                      &vlen, &value, &id_out, &bdata));
			EXPECT_STREQ(value, val);
			EXPECT_STREQ(id_out, id);
		}
	}
	PASS();
}

/*
 * 13c. Exhaustive lookup: verify every one of the 200 entries in map 0
 *      returns the correct value and ID.  This exercises the tsearch tree
 *      thoroughly for a single map.
 */
static void
test_bulk_exhaustive_lookup(void)
{
	int e;
	bool_t secure;
	unsigned int vlen;
	const char *value, *id_out;
	void *bdata;
	char key[32], id[32], val[128], mapname[32];

	test_begin("bulk: exhaustive lookup of all 200 entries in map 0");

	bmap(mapname, 0);
	for (e = 0; e < BULK_N_ENTRIES; e++) {
		bkey(key, 0, e);
		bid(id, 0, e);
		bval(val, 0, e);
		EXPECT_TRUE(map_match(STATE, BULK_DOMAIN, mapname, &secure,
		                      strlen(key), key,
		                      &vlen, &value, &id_out, &bdata));
		EXPECT_STREQ(value, val);
		EXPECT_STREQ(id_out, id);
	}
	PASS();
}

/*
 * 13d. Iteration: walk all entries in map 1 via map_first / map_next and
 *      count them.  The count must equal BULK_N_ENTRIES.
 */
static void
test_bulk_iteration_count(void)
{
	bool_t secure;
	unsigned int klen, vlen;
	char *key = NULL, *value = NULL;
	char *nkey = NULL, *nvalue = NULL;
	char mapname[32];
	const char *id;
	int key_index, count;

	test_begin("bulk: iterate all 200 entries in one map via map_first/map_next");

	bmap(mapname, 1);

	if (!map_first(STATE, BULK_DOMAIN, mapname, &secure,
	               &klen, &key, &vlen, &value, &id, &key_index)) {
		test_fail(__FILE__, __LINE__,
		          "map_first returned FALSE on a non-empty bulk map");
		return;
	}
	count = 1;
	while (map_next(STATE, BULK_DOMAIN, mapname, &secure,
	                klen, key, &klen, &nkey, &vlen, &nvalue)) {
		key = nkey;
		count++;
		if (count > BULK_N_ENTRIES * 2)
			break; /* runaway guard */
	}
	EXPECT_EQ(count, BULK_N_ENTRIES);
	PASS();
}

/*
 * 13e. Cross-map isolation: each entry's key must be found in its own map
 *      and must NOT be found in the next map (which uses a different prefix).
 */
static void
test_bulk_cross_map_isolation(void)
{
	int m;
	bool_t secure;
	unsigned int vlen;
	const char *value, *id_out;
	void *bdata;
	char key[32], own_map[32], other_map[32];

	test_begin("bulk: entry keys are isolated between maps");

	for (m = 0; m < BULK_N_MAPS; m++) {
		int other = (m + 1) % BULK_N_MAPS;
		bmap(own_map,   m);
		bmap(other_map, other);
		/* Entry 0 of map m: present in own map, absent in the adjacent one. */
		bkey(key, m, 0);
		EXPECT_TRUE(map_match(STATE, BULK_DOMAIN, own_map, &secure,
		                      strlen(key), key,
		                      &vlen, &value, &id_out, &bdata));
		EXPECT_FALSE(map_match(STATE, BULK_DOMAIN, other_map, &secure,
		                       strlen(key), key,
		                       &vlen, &value, &id_out, &bdata));
	}
	PASS();
}

/*
 * 13f. Update: re-insert all 200 entries in map 2 with a distinct value.
 *      The map size must remain 200; spot-checks confirm the new values.
 */
static void
test_bulk_update(void)
{
	int e;
	bool_t secure;
	unsigned int vlen;
	const char *value, *id_out;
	void *bdata;
	char key[32], id[32], val[128], mapname[32];

	test_begin("bulk: update all 200 entries in map 2, verify new values");

	bmap(mapname, 2);
	for (e = 0; e < BULK_N_ENTRIES; e++) {
		bkey(key, 2, e);
		bid(id, 2, e);
		bval_upd(val, 2, e);
		add_entry(BULK_DOMAIN, mapname, id, key, val);
	}

	EXPECT_EQ(map_data_get_map_size(STATE, BULK_DOMAIN, mapname),
	          BULK_N_ENTRIES);

	for (e = 0; e < BULK_N_ENTRIES; e += 40) {
		bkey(key, 2, e);
		bval_upd(val, 2, e);
		EXPECT_TRUE(map_match(STATE, BULK_DOMAIN, mapname, &secure,
		                      strlen(key), key,
		                      &vlen, &value, &id_out, &bdata));
		EXPECT_STREQ(value, val);
	}
	PASS();
}

/*
 * 13g. Partial removal: unset the first half of entries in map 5.
 *      Size must halve; deleted entries must be absent, survivors present.
 */
static void
test_bulk_unset_half(void)
{
	int e;
	bool_t secure;
	unsigned int vlen;
	const char *value, *id_out;
	void *bdata;
	char key[32], id[32], mapname[32];

	test_begin("bulk: unset first 100 entries in map 5, verify survivors");

	bmap(mapname, 5);

	for (e = 0; e < BULK_N_ENTRIES / 2; e++) {
		bid(id, 5, e);
		map_data_unset_entry(STATE, BULK_DOMAIN, mapname, id);
	}

	EXPECT_EQ(map_data_get_map_size(STATE, BULK_DOMAIN, mapname),
	          BULK_N_ENTRIES / 2);

	/* Deleted entries must be absent. */
	for (e = 0; e < BULK_N_ENTRIES / 2; e += 25) {
		bkey(key, 5, e);
		EXPECT_FALSE(map_match(STATE, BULK_DOMAIN, mapname, &secure,
		                       strlen(key), key,
		                       &vlen, &value, &id_out, &bdata));
	}

	/* Surviving entries must be present. */
	for (e = BULK_N_ENTRIES / 2; e < BULK_N_ENTRIES; e += 25) {
		bkey(key, 5, e);
		EXPECT_TRUE(map_match(STATE, BULK_DOMAIN, mapname, &secure,
		                      strlen(key), key,
		                      &vlen, &value, &id_out, &bdata));
	}
	PASS();
}

/*
 * 13h. clear_map: wipe all entries from map 11; the adjacent map 10 must
 *      remain intact.
 */
static void
test_bulk_clear(void)
{
	bool_t supported, secure;
	unsigned int vlen;
	const char *value, *id_out;
	void *bdata;
	char key[32], cleared[32], adjacent[32];

	test_begin("bulk: clear map 11, adjacent map 10 unaffected");

	bmap(cleared,  11);
	bmap(adjacent, 10);

	map_data_clear_map(STATE, BULK_DOMAIN, cleared);

	/* Map is still registered but empty. */
	EXPECT_TRUE(map_supports_map(STATE, BULK_DOMAIN, cleared,
	                             &supported, &secure));
	EXPECT_TRUE(supported);
	EXPECT_EQ(map_data_get_map_size(STATE, BULK_DOMAIN, cleared), 0);

	/* Spot-check: cleared map's entries are absent. */
	bkey(key, 11, 0);
	EXPECT_FALSE(map_match(STATE, BULK_DOMAIN, cleared, &secure,
	                       strlen(key), key,
	                       &vlen, &value, &id_out, &bdata));

	/* Adjacent map is untouched. */
	EXPECT_EQ(map_data_get_map_size(STATE, BULK_DOMAIN, adjacent),
	          BULK_N_ENTRIES);
	bkey(key, 10, 0);
	EXPECT_TRUE(map_match(STATE, BULK_DOMAIN, adjacent, &secure,
	                      strlen(key), key,
	                      &vlen, &value, &id_out, &bdata));
	PASS();
}

/*
 * 13i. Total entry count after all bulk mutations.
 *
 * Starting:           12 maps × 200 entries = 2400
 * test_bulk_update:   map 2 updated in-place → count unchanged
 * test_bulk_unset_half: map 5 loses 100 entries → −100
 * test_bulk_clear:    map 11 wiped            → −200
 *                                               ────
 * Expected total:                              2100
 */
static void
test_bulk_total_size(void)
{
	int m, total, expected;
	char mapname[32];

	test_begin("bulk: total entry count after update + unset-half + clear");

	total = 0;
	for (m = 0; m < BULK_N_MAPS; m++) {
		bmap(mapname, m);
		total += map_data_get_map_size(STATE, BULK_DOMAIN, mapname);
	}

	expected = BULK_N_MAPS * BULK_N_ENTRIES  /* initial full load  */
	           - BULK_N_ENTRIES / 2          /* map 5: half unset  */
	           - BULK_N_ENTRIES;             /* map 11: cleared    */

	EXPECT_EQ(total, expected);
	PASS();
}

/* =========================================================================
 * 14. Multi-threaded concurrent access
 *
 * A dedicated MT_N_DOMAINS × MT_N_MAPS × MT_N_ENTRIES = 3 600-entry dataset
 * in the "mt.domain.*" namespace is populated once (test_mt_populate) and
 * then exercised by sub-tests using real NSPR PRThread threads.
 *
 * Locking protocol: every thread follows the same protocol as the real
 * server – call map_rdlock() before any read, map_wrlock() before any
 * write, map_unlock() on exit.  The test stubs route those calls to the
 * underlying PRRWLock so genuine concurrent exclusion is enforced.
 *
 * Sub-tests:
 *   14a  populate     – single-threaded setup, verify sizes
 *   14b  readers only – 8 concurrent readers, no writers; misses must be 0
 *   14c  mixed        – 8 readers + 4 update-writers; writers only call
 *                       set_entry so entry count stays constant; after join
 *                       misses must still be 0 and sizes must be unchanged
 *   14d  writer storm – 8 writers race on a narrow entry range mixing set
 *                       and unset; after join the dataset is restored and
 *                       sizes are verified
 *   14e  total size   – grand total across all MT domains / maps
 *   14f  stress       – threads run randomised mixed operations for at
 *                       least MT_STRESS_SECS seconds:
 *                         50 % read        – map_match on canonical entry
 *                         15 % update      – set_entry on existing key
 *                         10 % insert-new  – set_entry on extra key-space
 *                         10 % pure-unset  – unset_entry only, no re-add
 *                                           (models entries leaving a map
 *                                           when a directory attribute changes)
 *                         15 % destructive – unset then re-set same entry
 *                       plus rebuild workers each holding the write lock
 *                       across a full clear_map + MT_N_ENTRIES re-inserts
 *                       (models backend_shr_set_config_entry_add / Pattern C);
 *                       after join mt_purge_extra + mt_restore_all bring the
 *                       dataset back to canonical state for size verification
 * ========================================================================= */

#define MT_N_DOMAINS  4
#define MT_N_MAPS     6
#define MT_N_ENTRIES  150
#define MT_N_READERS  8
#define MT_N_WRITERS  4
#define MT_ITERS_R    400   /* lookup iterations per reader thread */
#define MT_ITERS_W    150   /* write  iterations per writer thread */

/* Key-space generators for the MT namespace. */
static void mt_domain(char *buf, int d)
{ snprintf(buf, 32, "mt.domain.%02d", d); }

static void mt_map(char *buf, int m)
{ snprintf(buf, 32, "mt.map.%02d", m); }

static void mt_key(char *buf, int d, int m, int e)
{ snprintf(buf, 48, "mt-%02d-%02d-%03d", d, m, e); }

static void mt_id(char *buf, int d, int m, int e)
{ snprintf(buf, 64, "uid=mt-%02d-%02d-%03d", d, m, e); }

/* Extra entry key-space: entries inserted by writers during the stress test.
 * These are distinct from the canonical [0, MT_N_ENTRIES) range so their
 * presence cannot accidentally satisfy a canonical-range lookup. */
#define MT_N_EXTRA  50   /* extra slots per domain×map that writers may create */

static void mt_extra_key(char *buf, int d, int m, int e)
{ snprintf(buf, 32, "mt-xtra-%02d-%02d-%02d", d, m, e); }

static void mt_extra_id(char *buf, int d, int m, int e)
{ snprintf(buf, 64, "uid=mt-xtra-%02d-%02d-%02d", d, m, e); }

static void mt_val(char *buf, int d, int m, int e)
{ snprintf(buf, 128, "mt-%02d-%02d-%03d:x:%d:%d:MT:/home/mt:/bin/sh",
           d, m, e, 3000 + e, 3000 + d); }

/* Writer-stamped value – distinct prefix so it cannot be confused with mt_val */
static void mt_val_w(char *buf, int tid, int d, int m, int e)
{ snprintf(buf, 128, "WR%02d:mt-%02d-%02d-%03d:x:%d:%d:/home/mt:/bin/sh",
           tid, d, m, e, 3000 + e, 3000 + d); }

/* Thread argument structures.
 * Fields are written only by the owning thread and read only by the main
 * thread after PR_JoinThread() returns; no extra synchronisation needed. */
struct rd_args {
	int tid;
	int iters;
	int hits;    /* entries found by map_match  */
	int misses;  /* entries not found           */
};

struct wr_args {
	int tid;
	int iters;
	int writes;  /* successful write operations */
};

/*
 * Reader thread: each iteration acquires a read lock, calls map_match for
 * one deterministically chosen entry, then releases the lock.  The entry
 * coordinates are spread across all domains / maps / entries so that threads
 * do not all converge on the same internal tree bucket.
 */
static void
mt_reader(void *arg)
{
	struct rd_args *a = (struct rd_args *)arg;
	int i, d, m, e;
	char domain[32], mapname[32], key[48];
	bool_t secure, found;
	unsigned int vlen;
	const char *value, *id;
	void *bdata;

	for (i = 0; i < a->iters; i++) {
		d = (i + a->tid * 13) % MT_N_DOMAINS;
		m = (i + a->tid *  7) % MT_N_MAPS;
		e = (i * (a->tid + 1) * 3 + 37) % MT_N_ENTRIES;

		mt_domain(domain, d);
		mt_map(mapname, m);
		mt_key(key, d, m, e);

		map_rdlock();
		found = map_match(STATE, domain, mapname, &secure,
				  strlen(key), key, &vlen, &value, &id, &bdata);
		map_unlock();

		if (found) a->hits++;
		else       a->misses++;
	}
}

/*
 * Updating writer: acquires a write lock, re-inserts one entry with a
 * thread-stamped value (never calls unset, so the entry count is stable),
 * then releases the lock.
 */
static void
mt_writer_update(void *arg)
{
	struct wr_args *a = (struct wr_args *)arg;
	int i, d, m, e;
	char domain[32], mapname[32], key[48], id[64], val[128];
	char *keys[2], *vals[2];

	for (i = 0; i < a->iters; i++) {
		d = (i + a->tid * 11) % MT_N_DOMAINS;
		m = (i + a->tid *  5) % MT_N_MAPS;
		e = (i * (a->tid + 2) * 7 + 19) % MT_N_ENTRIES;

		mt_domain(domain, d);
		mt_map(mapname, m);
		mt_key(key, d, m, e);
		mt_id(id, d, m, e);
		mt_val_w(val, a->tid, d, m, e);

		keys[0] = key;  keys[1] = NULL;
		vals[0] = val;  vals[1] = NULL;

		map_wrlock();
		map_data_set_entry(STATE, domain, mapname, id,
				   NULL, keys, NULL, vals, NULL, NULL);
		map_unlock();

		a->writes++;
	}
}

/*
 * Storm writer: alternates set and unset on a narrow entry range so that
 * multiple storm writers heavily contend with each other.  After the storm
 * the caller repopulates any entries that were left unset.
 */
static void
mt_writer_storm(void *arg)
{
	struct wr_args *a = (struct wr_args *)arg;
	int i, d, m, e;
	char domain[32], mapname[32], key[48], id[64], val[128];
	char *keys[2], *vals[2];
	int narrow = MT_N_ENTRIES / 4;  /* concentrate contention */

	for (i = 0; i < a->iters; i++) {
		d = (a->tid + i) % MT_N_DOMAINS;
		m = (a->tid * 3 + i) % MT_N_MAPS;
		e = (i * (a->tid + 1)) % narrow;

		mt_domain(domain, d);
		mt_map(mapname, m);
		mt_key(key, d, m, e);
		mt_id(id, d, m, e);
		mt_val_w(val, a->tid, d, m, e);

		keys[0] = key;  keys[1] = NULL;
		vals[0] = val;  vals[1] = NULL;

		map_wrlock();
		if (i % 3 == 0)
			map_data_unset_entry(STATE, domain, mapname, id);
		else
			map_data_set_entry(STATE, domain, mapname, id,
					   NULL, keys, NULL, vals, NULL, NULL);
		map_unlock();

		a->writes++;
	}
}

/* Helpers shared by several MT sub-tests ---------------------------------- */

/* Spawn n threads running fn with argument array arg[0..n-1].
 *
 * Returns 1 if every PR_CreateThread call succeeded, 0 otherwise.  Callers
 * MUST check the return value with EXPECT_TRUE(ok) BEFORE evaluating
 * per-thread result counters: a failed spawn leaves the corresponding arg[]
 * element at its initial (zero) value, which can make aggregation assertions
 * pass spuriously or fail with a misleading total.  Checking ok first
 * produces a clear failure message and aborts the test before any aggregation
 * assertion is reached. */
static int
mt_spawn(PRThread **thr, int n,
	 void (*fn)(void *), void *arg, size_t arg_stride)
{
	int i, ok = 1;
	char *base = (char *)arg;
	for (i = 0; i < n; i++) {
		thr[i] = PR_CreateThread(PR_USER_THREAD, fn,
					 base + i * arg_stride,
					 PR_PRIORITY_NORMAL, PR_GLOBAL_THREAD,
					 PR_JOINABLE_THREAD, 0);
		if (thr[i] == NULL) ok = 0;
	}
	return ok;
}

/* Join n threads, skipping NULL entries (failed creates). */
static void
mt_join(PRThread **thr, int n)
{
	int i;
	for (i = 0; i < n; i++)
		if (thr[i] != NULL) PR_JoinThread(thr[i]);
}

/* Remove every entry that stress writers may have inserted in the extra
 * key-space [0, MT_N_EXTRA).  Calling unset on an absent entry is a
 * no-op, so it is safe to call this unconditionally.
 *
 * PRECONDITION: must be called after all worker threads have joined
 * with the write lock held by the caller; map_data_unset_entry() does
 * not acquire the lock itself. */
static void
mt_purge_extra(void)
{
	int d, m, e;
	char domain[32], mapname[32], id[64];

	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			for (e = 0; e < MT_N_EXTRA; e++) {
				mt_extra_id(id, d, m, e);
				map_data_unset_entry(STATE, domain, mapname, id);
			}
		}
	}
}

/* Restore all MT_N_DOMAINS × MT_N_MAPS × MT_N_ENTRIES entries to their
 * canonical mt_val values.  Used after the writer storm.
 *
 * PRECONDITION: must be called after all worker threads have joined
 * with the write lock held by the caller; map_data_set_entry() does
 * not acquire the lock itself. */
static void
mt_restore_all(void)
{
	int d, m, e;
	char domain[32], mapname[32], key[48], id[64], val[128];
	char *keys[2], *vals[2];

	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			for (e = 0; e < MT_N_ENTRIES; e++) {
				mt_key(key, d, m, e);
				mt_id(id, d, m, e);
				mt_val(val, d, m, e);
				keys[0] = key;  keys[1] = NULL;
				vals[0] = val;  vals[1] = NULL;
				map_data_set_entry(STATE, domain, mapname, id,
						   NULL, keys, NULL, vals,
						   NULL, NULL);
			}
		}
	}
}

/* ---- 14a ---------------------------------------------------------------- */

/*
 * Populate the MT dataset (single-threaded; locking not required).
 * Verifies per-map sizes immediately.
 */
static void
test_mt_populate(void)
{
	int d, m, e;
	char domain[32], mapname[32], key[48], id[64], val[128];
	char *keys[2], *vals[2];

	test_begin("mt: populate 4 domains x 6 maps x 150 entries");

	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			map_data_set_map(STATE, domain, mapname, FALSE, NULL, NULL);
			for (e = 0; e < MT_N_ENTRIES; e++) {
				mt_key(key, d, m, e);
				mt_id(id, d, m, e);
				mt_val(val, d, m, e);
				keys[0] = key;  keys[1] = NULL;
				vals[0] = val;  vals[1] = NULL;
				map_data_set_entry(STATE, domain, mapname, id,
						   NULL, keys, NULL, vals,
						   NULL, NULL);
			}
			EXPECT_EQ(map_data_get_map_size(STATE, domain, mapname),
				  MT_N_ENTRIES);
		}
	}
	PASS();
}

/* ---- 14b ---------------------------------------------------------------- */

/*
 * 8 concurrent reader threads, no writers.
 * Every lookup must hit (misses == 0) because the dataset is fully populated
 * and no one modifies it.
 */
static void
test_mt_readers_only(void)
{
	PRThread *thr[MT_N_READERS];
	struct rd_args arg[MT_N_READERS];
	int i, total_hits, total_misses, ok;

	test_begin("mt: 8 concurrent readers, zero writers");

	for (i = 0; i < MT_N_READERS; i++) {
		arg[i].tid    = i;
		arg[i].iters  = MT_ITERS_R;
		arg[i].hits   = 0;
		arg[i].misses = 0;
	}
	ok = mt_spawn(thr, MT_N_READERS, mt_reader, arg, sizeof(arg[0]));
	mt_join(thr, MT_N_READERS);

	/* All spawns succeeded; checked before aggregation so a failed spawn
	 * does not cause the per-thread total assertions below to pass
	 * spuriously (an absent thread contributes 0 rather than MT_ITERS_R). */
	EXPECT_TRUE(ok);

	total_hits = total_misses = 0;
	for (i = 0; i < MT_N_READERS; i++) {
		total_hits   += arg[i].hits;
		total_misses += arg[i].misses;
	}
	EXPECT_EQ(total_misses, 0);
	EXPECT_EQ(total_hits, MT_N_READERS * MT_ITERS_R);
	PASS();
}

/* ---- 14c ---------------------------------------------------------------- */

/*
 * 8 reader threads + 4 update-writer threads run concurrently.
 * Writers call map_data_set_entry only (never unset), so:
 *   • entries are always present → reader miss count must be 0
 *   • entry count per map must not change
 */
static void
test_mt_mixed(void)
{
	PRThread *rthr[MT_N_READERS], *wthr[MT_N_WRITERS];
	struct rd_args rarg[MT_N_READERS];
	struct wr_args warg[MT_N_WRITERS];
	int i, d, m, total_misses, ok;
	char domain[32], mapname[32];

	test_begin("mt: 8 readers + 4 update-writers concurrently");

	for (i = 0; i < MT_N_READERS; i++) {
		rarg[i].tid    = i;
		rarg[i].iters  = MT_ITERS_R;
		rarg[i].hits   = 0;
		rarg[i].misses = 0;
	}
	for (i = 0; i < MT_N_WRITERS; i++) {
		warg[i].tid    = i;
		warg[i].iters  = MT_ITERS_W;
		warg[i].writes = 0;
	}

	ok  = mt_spawn(rthr, MT_N_READERS, mt_reader,
		       rarg, sizeof(rarg[0]));
	ok &= mt_spawn(wthr, MT_N_WRITERS, mt_writer_update,
		       warg, sizeof(warg[0]));

	mt_join(rthr, MT_N_READERS);
	mt_join(wthr, MT_N_WRITERS);

	/* All spawns succeeded; checked before aggregation — see mt_spawn. */
	EXPECT_TRUE(ok);

	/* Writers only call set_entry → no entries removed → no misses. */
	total_misses = 0;
	for (i = 0; i < MT_N_READERS; i++)
		total_misses += rarg[i].misses;
	EXPECT_EQ(total_misses, 0);

	/* Every map must still hold exactly MT_N_ENTRIES entries. */
	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			EXPECT_EQ(map_data_get_map_size(STATE, domain, mapname),
				  MT_N_ENTRIES);
		}
	}
	PASS();
}

/* ---- 14d ---------------------------------------------------------------- */

/*
 * Writer storm: 8 threads race on a narrow entry range (first quarter of
 * MT_N_ENTRIES per map), mixing set and unset to maximise write-write
 * contention.  After all threads join, mt_restore_all() re-inserts any
 * entries that were left absent, then per-map sizes are verified.
 */
static void
test_mt_writer_storm(void)
{
	int n_storm = MT_N_WRITERS * 2;
	PRThread *wthr[MT_N_WRITERS * 2];
	struct wr_args warg[MT_N_WRITERS * 2];
	int i, d, m, ok;
	char domain[32], mapname[32];

	test_begin("mt: 8-writer storm then verify consistent state");

	for (i = 0; i < n_storm; i++) {
		warg[i].tid    = i;
		warg[i].iters  = MT_ITERS_W;
		warg[i].writes = 0;
	}
	ok = mt_spawn(wthr, n_storm, mt_writer_storm, warg, sizeof(warg[0]));
	mt_join(wthr, n_storm);

	/* All spawns succeeded; checked before map-state assertions — see mt_spawn. */
	EXPECT_TRUE(ok);

	/* Restore and verify every map.  Write lock required: mt_restore_all
	 * calls map_data_set_entry without acquiring the lock itself. */
	map_wrlock();
	mt_restore_all();
	map_unlock();
	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			EXPECT_EQ(map_data_get_map_size(STATE, domain, mapname),
				  MT_N_ENTRIES);
		}
	}
	PASS();
}

/* ---- 14f ---------------------------------------------------------------- */

/*
 * Time-bounded stress test: runs for MT_STRESS_SECS seconds, mixing random
 * reads, updates, new-entry inserts, pure deletes, and destructive operations
 * across all MT domains and maps.
 *
 * Each stress worker draws a random operation class on every iteration:
 *   50 % – read        (map_match on a canonical entry; miss is valid)
 *   15 % – update      (map_data_set_entry on existing key, count stable)
 *   10 % – insert-new  (map_data_set_entry on extra key-space entry)
 *   10 % – pure-unset  (map_data_unset_entry only, no re-add – models an
 *                        entry leaving the map because a directory attribute
 *                        changed so it no longer matches the set filter)
 *   15 % – destructive (map_data_unset_entry then re-set same canonical entry)
 *
 * Randomisation uses rand_r() with a per-thread seed so threads never share
 * PRNG state and no extra synchronisation is required.
 *
 * After all threads have joined, mt_purge_extra() removes any inserted extra
 * entries, mt_restore_all() re-instates any canonical entries that were left
 * absent by pure-unset or destructive operations, and per-map sizes are
 * verified.
 */

#ifndef MT_STRESS_SECS
#define MT_STRESS_SECS     60   /* minimum wall-clock run time */
#endif
#define MT_STRESS_READERS   8
#define MT_STRESS_WRITERS   4

struct stress_args {
	int tid;
	time_t deadline;   /* absolute time_t when the thread must stop */
	/* counters – written only by the owning thread */
	long reads;
	long updates;
	long inserts;      /* new entries added in the extra key-space */
	long deletes;      /* canonical entries removed without re-add */
	long destructive;
	long total;
};

static void
mt_stress_worker(void *arg)
{
	struct stress_args *a = (struct stress_args *)arg;
	/* Seed derived from thread ID via one LCG step.  The cast to
	 * unsigned int is intentional: we only need a 32-bit seed for
	 * rand_r() and the truncation spreads the per-thread seeds apart. */
	unsigned int seed = (unsigned int)(a->tid * 6364136223846793005ULL + 1);
	char domain[32], mapname[32], key[48], id[64], val[128];
	char xkey[32], xid[64];   /* extra key-space buffers for insert-new */
	char *keys[2], *vals[2];
	int d, m, e, xe, op;

	while (time(NULL) < a->deadline) {
		/* Pick random coordinates in the canonical entry space. */
		d  = (int)(rand_r(&seed) % (unsigned)MT_N_DOMAINS);
		m  = (int)(rand_r(&seed) % (unsigned)MT_N_MAPS);
		e  = (int)(rand_r(&seed) % (unsigned)MT_N_ENTRIES);
		op = (int)(rand_r(&seed) % 100);

		mt_domain(domain, d);
		mt_map(mapname, m);

		/* Op distribution (out of 100):
		 *   [  0, 50) = 50%  read
		 *   [ 50, 65) = 15%  update-write (canonical entry, in-place)
		 *   [ 65, 75) = 10%  insert-new   (extra key-space)
		 *   [ 75, 85) = 10%  pure-unset   (canonical entry, no re-add)
		 *   [ 85,100) = 15%  destructive  (unset + re-set canonical) */
		if (op < 50) {
			/* Read: look up a canonical entry; a miss is valid if a
			 * concurrent pure-unset or rebuild removed it. */
			bool_t secure, found;
			unsigned int vlen;
			const char *value, *idp;
			void *bdata;

			mt_key(key, d, m, e);
			map_rdlock();
			found = map_match(STATE, domain, mapname, &secure,
					  strlen(key), key,
					  &vlen, &value, &idp, &bdata);
			map_unlock();
			(void)found;
			a->reads++;
		} else if (op < 65) {
			/* Update-write: overwrite a canonical entry in-place,
			 * keeping the entry count stable. */
			mt_key(key, d, m, e);
			mt_id(id, d, m, e);
			mt_val_w(val, a->tid, d, m, e);
			keys[0] = key;  keys[1] = NULL;
			vals[0] = val;  vals[1] = NULL;

			map_wrlock();
			map_data_set_entry(STATE, domain, mapname, id,
					   NULL, keys, NULL, vals, NULL, NULL);
			map_unlock();
			a->updates++;
		} else if (op < 75) {
			/* Insert-new: add a brand-new entry in the extra
			 * key-space.  Reflects real-life writers that grow a
			 * map as new objects arrive from the directory. */
			xe = (int)(rand_r(&seed) % (unsigned)MT_N_EXTRA);
			mt_extra_key(xkey, d, m, xe);
			mt_extra_id(xid, d, m, xe);
			mt_val_w(val, a->tid, d, m, xe);
			keys[0] = xkey;  keys[1] = NULL;
			vals[0] = val;   vals[1] = NULL;

			map_wrlock();
			map_data_set_entry(STATE, domain, mapname, xid,
					   NULL, keys, NULL, vals, NULL, NULL);
			map_unlock();
			a->inserts++;
		} else if (op < 85) {
			/* Pure-unset: remove a canonical entry without
			 * re-adding it.  Models backend_shr_modify_entry_cb
			 * when the pre-image matches the set filter but the
			 * post-image does not (e.g. account disabled, entry
			 * moved out of the searched subtree). */
			mt_key(key, d, m, e);
			mt_id(id, d, m, e);

			map_wrlock();
			map_data_unset_entry(STATE, domain, mapname, id);
			map_unlock();
			a->deletes++;
		} else {
			/* Destructive: unset a canonical entry then re-set it,
			 * maximising write-write contention on hot entries. */
			mt_key(key, d, m, e);
			mt_id(id, d, m, e);
			mt_val_w(val, a->tid, d, m, e);
			keys[0] = key;  keys[1] = NULL;
			vals[0] = val;  vals[1] = NULL;

			map_wrlock();
			map_data_unset_entry(STATE, domain, mapname, id);
			map_data_set_entry(STATE, domain, mapname, id,
					   NULL, keys, NULL, vals, NULL, NULL);
			map_unlock();
			a->destructive++;
		}

		a->total++;
	}
}

/*
 * Rebuild worker: models backend_shr_set_config_entry_add() (Pattern C).
 *
 * Each iteration picks a random domain×map, acquires the write lock, calls
 * map_data_clear_map(), and then re-inserts all MT_N_ENTRIES canonical
 * entries before releasing the lock.  Readers are therefore blocked for the
 * entire duration of the repopulation loop, exactly as they are in the real
 * server when a set-configuration entry is modified.
 *
 * Using canonical mt_val values means any entries later verified by
 * mt_restore_all() that were rebuilt last by this worker will already be
 * correct; the post-test restore simply handles maps not touched last by a
 * rebuild worker.
 */
#define MT_STRESS_REBUILDERS  2

struct rebuild_args {
	int tid;
	time_t deadline;
	long rebuilds;   /* number of full clear+repopulate cycles completed */
	long total;
};

static void
mt_rebuild_worker(void *arg)
{
	struct rebuild_args *a = (struct rebuild_args *)arg;
	/* Seed derived from thread ID via one LCG step (intentional
	 * 64→32 bit truncation; see mt_stress_worker for rationale). */
	unsigned int seed = (unsigned int)(a->tid * 2862933555777941757ULL + 1);
	char domain[32], mapname[32], key[48], id[64], val[128];
	char *keys[2], *vals[2];
	int d, m, e;

	/* keys[0]/vals[0] point into the on-stack buffers key/val.  They are
	 * set once here because map_data_set_entry() copies its inputs via
	 * map_data_save_list()/xmemdup(), so overwriting the buffers each
	 * iteration is safe. */
	keys[0] = key;  keys[1] = NULL;
	vals[0] = val;  vals[1] = NULL;

	while (time(NULL) < a->deadline) {
		d = (int)(rand_r(&seed) % (unsigned)MT_N_DOMAINS);
		m = (int)(rand_r(&seed) % (unsigned)MT_N_MAPS);

		mt_domain(domain, d);
		mt_map(mapname, m);

		/* Hold the write lock across the full clear + repopulate so
		 * that readers see either the old full map or the newly rebuilt
		 * full map, never an empty or partially filled intermediate. */
		map_wrlock();
		map_data_clear_map(STATE, domain, mapname);
		for (e = 0; e < MT_N_ENTRIES; e++) {
			mt_key(key, d, m, e);
			mt_id(id, d, m, e);
			mt_val(val, d, m, e);
			map_data_set_entry(STATE, domain, mapname, id,
					   NULL, keys, NULL, vals, NULL, NULL);
		}
		map_unlock();

		a->rebuilds++;
		a->total++;
	}
}

static void
test_mt_stress(void)
{
	int n_stress   = MT_STRESS_READERS + MT_STRESS_WRITERS;
	int n_rebuild  = MT_STRESS_REBUILDERS;
	PRThread *sthr[MT_STRESS_READERS + MT_STRESS_WRITERS];
	PRThread *rthr[MT_STRESS_REBUILDERS];
	struct stress_args  sarg[MT_STRESS_READERS + MT_STRESS_WRITERS];
	struct rebuild_args rarg[MT_STRESS_REBUILDERS];
	time_t deadline = time(NULL) + MT_STRESS_SECS;
	int i, d, m, ok;
	long total_ops = 0;
	char domain[32], mapname[32];

	test_begin("mt: 60-second mixed stress (read/update/insert/delete/destructive+rebuild)");

	for (i = 0; i < n_stress; i++) {
		sarg[i].tid         = i;
		sarg[i].deadline    = deadline;
		sarg[i].reads       = 0;
		sarg[i].updates     = 0;
		sarg[i].inserts     = 0;
		sarg[i].deletes     = 0;
		sarg[i].destructive = 0;
		sarg[i].total       = 0;
	}
	for (i = 0; i < n_rebuild; i++) {
		rarg[i].tid      = n_stress + i;   /* distinct tid from stress workers */
		rarg[i].deadline = deadline;
		rarg[i].rebuilds = 0;
		rarg[i].total    = 0;
	}

	ok  = mt_spawn(sthr, n_stress,  mt_stress_worker,  sarg, sizeof(sarg[0]));
	ok &= mt_spawn(rthr, n_rebuild, mt_rebuild_worker, rarg, sizeof(rarg[0]));

	mt_join(sthr, n_stress);
	mt_join(rthr, n_rebuild);

	for (i = 0; i < n_stress;  i++) total_ops += sarg[i].total;
	for (i = 0; i < n_rebuild; i++) total_ops += rarg[i].total;

	/* Remove extra entries inserted by writers, then restore any canonical
	 * entries absent due to pure-unset or the last rebuild cycle.
	 * Always done before any assertions so the map state is clean
	 * regardless of test outcome (EXPECT_* macros return early).
	 * Write lock required: mt_purge_extra/mt_restore_all call
	 * map_data_unset_entry/map_data_set_entry without acquiring it. */
	map_wrlock();
	mt_purge_extra();
	mt_restore_all();
	map_unlock();
	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			EXPECT_EQ(map_data_get_map_size(STATE, domain, mapname),
				  MT_N_ENTRIES);
		}
	}

	/* Thread-spawn must have succeeded and at least one operation must
	 * have completed across all threads.  Per-thread totals are not
	 * individually asserted: under valgrind the rebuild workers can
	 * hold the write lock for many seconds per cycle (150 allocating
	 * set_entry calls), starving stress threads entirely. */
	EXPECT_TRUE(ok);
	EXPECT_TRUE(total_ops > 0);

	printf("  [%ld total ops across %d stress + %d rebuild threads] ",
	       total_ops, n_stress, n_rebuild);
	PASS();
}

/* ---- 14e ---------------------------------------------------------------- */

/*
 * Grand total across all MT domains / maps.
 *
 * ORDERING DEPENDENCY: relies on test_mt_stress() having already called
 * mt_purge_extra() + mt_restore_all() so that every map holds exactly
 * MT_N_ENTRIES canonical entries.  Do not move this test before
 * test_mt_stress() in main() without also adding equivalent cleanup here.
 */
static void
test_mt_total_size(void)
{
	int d, m, total, expected;
	char domain[32], mapname[32];

	test_begin("mt: grand total entry count after all concurrent tests");

	total = 0;
	for (d = 0; d < MT_N_DOMAINS; d++) {
		mt_domain(domain, d);
		for (m = 0; m < MT_N_MAPS; m++) {
			mt_map(mapname, m);
			total += map_data_get_map_size(STATE, domain, mapname);
		}
	}
	expected = MT_N_DOMAINS * MT_N_MAPS * MT_N_ENTRIES;
	EXPECT_EQ(total, expected);
	PASS();
}

/* =========================================================================
 * 15. Monitor-enabled locking paths
 *
 * Exercise the thread-local state machine in map_rdlock / map_wrlock /
 * map_unlock when rw_monitor_enabled() returns MAP_MONITOR_ENABLED.
 * test_monitor_enable() / test_monitor_disable() are in test_map_stubs.c.
 *
 * Each test captures intermediate monitor state into locals, then
 * releases all locks before asserting so that a failing EXPECT does not
 * leave locks held and deadlock subsequent tests.
 * ========================================================================= */

extern void test_monitor_enable(void);
extern void test_monitor_disable(void);

/* 15a – rdlock → unlock */
static void
test_monitor_rdlock_unlock(void)
{
	int s1, c1;
	test_begin("monitor: rdlock then unlock transitions status/count correctly");
	test_monitor_enable();
	map_rdlock();
	s1 = get_plugin_monitor_status();
	c1 = get_plugin_monitor_count();
	map_unlock();   /* always release before asserting */
	EXPECT_EQ(s1, MAP_RLOCK_HELD);
	EXPECT_EQ(c1, 1);
	EXPECT_EQ(get_plugin_monitor_status(), MAP_RWLOCK_FREE);
	EXPECT_EQ(get_plugin_monitor_count(),  0);
	test_monitor_disable();
	PASS();
}

/* 15b – wrlock → unlock */
static void
test_monitor_wrlock_unlock(void)
{
	int s1, c1;
	test_begin("monitor: wrlock then unlock transitions status/count correctly");
	test_monitor_enable();
	map_wrlock();
	s1 = get_plugin_monitor_status();
	c1 = get_plugin_monitor_count();
	map_unlock();   /* always release before asserting */
	EXPECT_EQ(s1, MAP_WLOCK_HELD);
	EXPECT_EQ(c1, 1);
	EXPECT_EQ(get_plugin_monitor_status(), MAP_RWLOCK_FREE);
	EXPECT_EQ(get_plugin_monitor_count(),  0);
	test_monitor_disable();
	PASS();
}

/* 15c – re-entrant wrlock: count reaches 2, then drains to 0 */
static void
test_monitor_reentrant_wrlock(void)
{
	int s2, c2, s_mid, c_mid;
	test_begin("monitor: re-entrant wrlock increments count; two unlocks restore FREE");
	test_monitor_enable();
	map_wrlock();               /* first acquire  – count 0 -> 1 */
	map_wrlock();               /* re-entrant     – count 1 -> 2 */
	s2    = get_plugin_monitor_status();
	c2    = get_plugin_monitor_count();
	map_unlock();               /* partial release – count 2 -> 1 */
	s_mid = get_plugin_monitor_status();
	c_mid = get_plugin_monitor_count();
	map_unlock();               /* final release   – count 1 -> 0 */
	EXPECT_EQ(s2,    MAP_WLOCK_HELD);
	EXPECT_EQ(c2,    2);
	EXPECT_EQ(s_mid, MAP_WLOCK_HELD);
	EXPECT_EQ(c_mid, 1);
	EXPECT_EQ(get_plugin_monitor_status(), MAP_RWLOCK_FREE);
	EXPECT_EQ(get_plugin_monitor_count(),  0);
	test_monitor_disable();
	PASS();
}

/* 15d – rdlock then wrlock upgrade: releases read, re-acquires write */
static void
test_monitor_rdlock_upgrade(void)
{
	int s1, c1, s2, c2, s_mid, c_mid;
	test_begin("monitor: rdlock then wrlock upgrade transitions status/count correctly");
	test_monitor_enable();
	map_rdlock();               /* read acquire   – status RLOCK, count 1 */
	s1    = get_plugin_monitor_status();
	c1    = get_plugin_monitor_count();
	map_wrlock();               /* upgrade        – status WLOCK, count 2 */
	s2    = get_plugin_monitor_status();
	c2    = get_plugin_monitor_count();
	map_unlock();               /* partial release – count 2 -> 1 */
	s_mid = get_plugin_monitor_status();
	c_mid = get_plugin_monitor_count();
	map_unlock();               /* final release   – count 1 -> 0 */
	EXPECT_EQ(s1,    MAP_RLOCK_HELD);
	EXPECT_EQ(c1,    1);
	EXPECT_EQ(s2,    MAP_WLOCK_HELD);
	EXPECT_EQ(c2,    2);
	EXPECT_EQ(s_mid, MAP_WLOCK_HELD);
	EXPECT_EQ(c_mid, 1);
	EXPECT_EQ(get_plugin_monitor_status(), MAP_RWLOCK_FREE);
	EXPECT_EQ(get_plugin_monitor_count(),  0);
	test_monitor_disable();
	PASS();
}

/* 15e – spurious double-unlock is detected and returns an error */
static void
test_monitor_double_unlock(void)
{
	int rc;
	test_begin("monitor: double-unlock returns error, does not silently succeed");
	test_monitor_enable();
	map_wrlock();    /* count → 1 */
	map_unlock();    /* count → 0; locks released */
	rc = map_unlock(); /* spurious: no lock held */
	EXPECT_EQ(rc, -1);
	EXPECT_EQ(get_plugin_monitor_status(), MAP_RWLOCK_FREE);
	EXPECT_EQ(get_plugin_monitor_count(),  0);
	test_monitor_disable();
	PASS();
}

/* =========================================================================
 * Entry point
 * ========================================================================= */

int
main(void)
{
	printf("=== map.c unit tests ===\n\n");

	/* Initialise the map subsystem once; tests share the same state. */
	if (map_init(NULL, STATE) != 0) {
		fprintf(stderr, "FATAL: map_init() failed\n");
		return 1;
	}

	/* Register the primary domain/map used by most tests.
	 * NOTE: test_init_done() (section 1) calls map_done() which destroys
	 * this registration.  test_register_map() (section 2) re-establishes
	 * DOMAIN/MAP_NAME.  All section 3+ tests that call add_entry() on
	 * DOMAIN/MAP_NAME depend on test_register_map() having already run;
	 * reordering sections 1-3 will silently break those tests. */
	map_data_set_map(STATE, DOMAIN, MAP_NAME, FALSE, NULL, NULL);

	/* 1. Lifecycle */
	printf("--- Lifecycle ---\n");
	test_init_done();

	/* 2. Domain / map registration — must precede section 3 (see above) */
	printf("\n--- Domain and map registration ---\n");
	test_supports_nonexistent_domain();
	test_supports_nonexistent_map();
	test_register_map();
	test_register_map_secure();
	test_unset_map();

	/* 3. Entry CRUD */
	printf("\n--- Entry CRUD ---\n");
	test_set_and_match();
	test_match_nonexistent_key();
	test_match_nonexistent_domain();
	test_check_entry_exists();
	test_check_entry_missing();
	test_unset_entry();
	test_unset_entry_nonexistent();
	test_unset_entry_nonexistent_map();

	/* 4. Update */
	printf("\n--- Entry update ---\n");
	test_update_entry();

	/* 5. Multi-key */
	printf("\n--- Multi-key entries ---\n");
	test_multikey_entry();

	/* 6. Iteration */
	printf("\n--- Iteration: map_first / map_next / map_next_id ---\n");
	test_first_on_empty_map();
	test_first_and_next();
	test_next_nonexistent_key();
	test_map_next_id();

	/* 7. Callbacks */
	printf("\n--- Iteration callbacks ---\n");
	test_foreach_entry_id();
	test_foreach_entry_id_missing();
	test_foreach_domain();
	test_foreach_map();

	/* 8. Size */
	printf("\n--- Size tracking ---\n");
	test_map_size();
	test_map_size_nonexistent();

	/* 9. Clear */
	printf("\n--- clear_map ---\n");
	test_clear_map();

	/* 10. Multiple domains */
	printf("\n--- Multiple domains ---\n");
	test_multiple_domains();

	/* 11. Backend data callbacks */
	printf("\n--- Backend data callbacks ---\n");
	test_backend_data_freed_on_unset();
	test_backend_data_freed_on_update();

	/* 12. Secure flag */
	printf("\n--- Secure map flag ---\n");
	test_match_secure_flag();

	/* 13. Bulk tests */
	printf("\n--- Bulk: %d maps x %d entries each ---\n",
	       BULK_N_MAPS, BULK_N_ENTRIES);
	test_bulk_populate();
	test_bulk_spot_lookup();
	test_bulk_exhaustive_lookup();
	test_bulk_iteration_count();
	test_bulk_cross_map_isolation();
	test_bulk_update();
	test_bulk_unset_half();
	test_bulk_clear();
	test_bulk_total_size();

	/* 14. Multi-threaded */
	printf("\n--- Multi-threaded: %d domains x %d maps x %d entries"
	       ", %d readers, %d writers ---\n",
	       MT_N_DOMAINS, MT_N_MAPS, MT_N_ENTRIES,
	       MT_N_READERS, MT_N_WRITERS);
	test_mt_populate();
	test_mt_readers_only();
	test_mt_mixed();
	test_mt_writer_storm();
	test_mt_stress();
	test_mt_total_size(); /* must follow test_mt_stress – see ORDERING DEPENDENCY */

	/* 15. Monitor-enabled locking paths */
	printf("\n--- Monitor-enabled locking paths ---\n");
	test_monitor_rdlock_unlock();
	test_monitor_wrlock_unlock();
	test_monitor_reentrant_wrlock();
	test_monitor_rdlock_upgrade();
	test_monitor_double_unlock();

	/* Tear down. */
	map_done(STATE);

	/* Report. */
	printf("\n=== Results: %d/%d passed ===\n",
	       g_tests_run - g_tests_failed, g_tests_run);

	return (g_tests_failed != 0) ? 1 : 0;
}
