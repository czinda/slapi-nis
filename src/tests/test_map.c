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

/* Our stub header stands in for the real slapi-plugin.h. */
#include "slapi-plugin.h"

/* The module under test. */
#include "../map.h"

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
 * failing EXPECT_* macro prints FAIL and returns early. */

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

	/* First entry. */
	EXPECT_TRUE(map_first(STATE, DOMAIN, "iter.map", &secure,
			      &klen, &key, &vlen, &value, &id, &key_index));
	EXPECT_TRUE(key != NULL);
	EXPECT_TRUE(value != NULL);

	/* Walk to next two entries. */
	EXPECT_TRUE(map_next(STATE, DOMAIN, "iter.map", &secure,
			     klen, key, &klen, &nkey, &vlen, &nvalue));
	EXPECT_TRUE(nkey != NULL);

	EXPECT_TRUE(map_next(STATE, DOMAIN, "iter.map", &secure,
			     klen, nkey, &klen, &key, &vlen, &value));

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

	/* Register the primary domain/map used by most tests. */
	map_data_set_map(STATE, DOMAIN, MAP_NAME, FALSE, NULL, NULL);

	/* 1. Lifecycle */
	printf("--- Lifecycle ---\n");
	test_init_done();

	/* 2. Domain / map registration */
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
	printf("\n--- Iteration: map_first / map_next ---\n");
	test_first_on_empty_map();
	test_first_and_next();
	test_next_nonexistent_key();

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

	/* Tear down. */
	map_done(STATE);

	/* Report. */
	printf("\n=== Results: %d/%d passed ===\n",
	       g_tests_run - g_tests_failed, g_tests_run);

	return (g_tests_failed != 0) ? 1 : 0;
}
