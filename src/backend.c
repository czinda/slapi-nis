#ifdef HAVE_CONFIG_H
#include "../config.h"
#endif

#include <sys/types.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nspr.h>
#include <secport.h>
#include <plarenas.h>
#include <dirsrv/slapi-plugin.h>

#include "backend.h"
#include "plugin.h"
#include "map.h"
#include "defaults.h"

/* The data we ask the map cache to keep, for us, for each map. */
struct backend_map_entry_cb_data {
	struct plugin_state *state;
	char *domain, *map, **bases, *filter, *key_attr, *value_fmt;
};

static char **
backend_dup_strlist(char **strlist)
{
	int i, l;
	char **ret, *s;
	/* Handle the NULL case. */
	if (strlist == NULL) {
		return NULL;
	}
	/* Count the amount of space needed for the strings. */
	for (i = 0, l = 0; (strlist[i] != NULL); i++) {
		l += (strlen(strlist[i]) + 1);
	}
	/* No strings = no list. */
	if (i == 0) {
		return NULL;
	}
	/* Allocate space for the array of pointers (with NULL terminator) and
	 * then the string data. */
	ret = malloc((i + 1) * sizeof(char *) + l);
	if (ret != NULL) {
		/* Figure out where the string data will start. */
		s = (char *) &ret[i + 1];
		for (i = 0; (strlist[i] != NULL); i++) {
			/* Set the address of this string, copy the data
			 * around, and then prepare the address of the next
			 * string. */
			ret[i] = s;
			strcpy(s, strlist[i]);
			s += (strlen(s) + 1);
		}
		/* NULL-terminate the array. */
		ret[i] = NULL;
	}
	return ret;
}

static void
backend_free_cb_data(void *data)
{
	struct backend_map_entry_cb_data *cb_data = data;
	if (cb_data != NULL) {
		free(cb_data->domain);
		free(cb_data->map);
		free(cb_data->bases);
		free(cb_data->filter);
		free(cb_data->key_attr);
		free(cb_data->value_fmt);
		free(cb_data);
	}
}

static struct backend_map_entry_cb_data *
backend_copy_cb_data(const struct backend_map_entry_cb_data *data)
{
	struct backend_map_entry_cb_data *ret;
	ret = malloc(sizeof(*ret));
	if (ret == NULL) {
		return NULL;
	}
	ret->state = data->state;
	ret->domain = strdup(data->domain);
	ret->map = strdup(data->map);
	ret->bases = backend_dup_strlist(data->bases);
	ret->filter = strdup(data->filter);
	ret->key_attr = strdup(data->key_attr);
	ret->value_fmt = strdup(data->value_fmt);
	if ((ret->domain == NULL) ||
	    (ret->map == NULL) ||
	    (ret->bases == NULL) ||
	    (ret->filter == NULL) ||
	    (ret->key_attr == NULL) ||
	    (ret->value_fmt == NULL)) {
		backend_free_cb_data(ret);
		return NULL;
	} return ret;
}

/* Given a map-entry directory entry, determine which keys it should have,
 * determine which value should be associated with those keys, and add them to
 * the map cache. */
static int
backend_map_entry_cb(Slapi_Entry *e, void *callback_data)
{
	struct backend_map_entry_cb_data *data;
	char *key, *value, *dn, **visited_dn;
	int i, j;
	data = callback_data;
	/* Pull out the name of the attribute which holds the key. */
	key = slapi_entry_attr_get_charptr(e, data->key_attr);
	/* Pull out the value format string and generate the value. XXX */
	value = slapi_entry_attr_get_charptr(e, data->value_fmt);
	/* Pull together the DN of this entry and the others we peeked at. */
	dn = slapi_entry_get_dn(e);
	visited_dn = NULL;
	/* If we actually generated a value, then set it for all keys. */
	if ((key != NULL) && (value != NULL)) {
		/* For each key, set the value. */
		slapi_log_error(SLAPI_LOG_PLUGIN,
				data->state->plugin_desc->spd_id,
				"setting domain/map/key/value "
				"\"%s\"/\"%s\"/\"%s\"(\"%s\")=\"%s\"\n",
				data->domain, data->map,
				key, dn, value);
		map_data_set_entry(data->state, data->domain, data->map,
				   dn, (const char **) visited_dn,
				   -1, key,
				   -1, value);
	} else {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				data->state->plugin_desc->spd_id,
				"no value for %s\n", dn);
		slapi_log_error(SLAPI_LOG_PLUGIN,
				data->state->plugin_desc->spd_id,
				"unsetting domain/map/id"
				"\"%s\"/\"%s\"/(\"%s\")\n",
				data->domain, data->map, dn);
		map_data_unset_entry_id(data->state,
					data->domain, data->map,
					dn);
	}
	slapi_ch_free_string(&value);
	slapi_ch_free_string(&key);
	return 0;
}

/*
 * Generate a copy of the filter string, with specific sequences replaced:
 * %d -> name of the domain
 * %m -> name of the map
 * %% -> literal '%'
 */
static char *
backend_map_config_filter(const char *fmt, const char *domain, const char *map)
{
	char *ret;
	int i, j, l;
	l = 0;
	for (i = 0; fmt[i] != '\0'; i++) {
		if (fmt[i] == '%') {
			switch (fmt[i + 1]) {
			case 'd':
				l += strlen(domain);
				i++;
				break;
			case 'm':
				l += strlen(map);
				i++;
				break;
			case '%':
				l++;
				i++;
				break;
			default:
				l++;
				break;
			}
		} else {
			l++;
		}
	}
	ret = malloc(l + 1);
	for (i = j = 0; fmt[i] != '\0'; i++) {
		if (fmt[i] == '%') {
			switch (fmt[i + 1]) {
			case 'd':
				strcpy(ret + j, domain);
				i++;
				j += strlen(domain);
				break;
			case 'm':
				strcpy(ret + j, map);
				i++;
				j += strlen(map);
				break;
			case '%':
				i++;
				ret[j++] = fmt[i];
				break;
			default:
				ret[j++] = fmt[i];
				break;
			}
		} else {
			ret[j++] = fmt[i];
		}
	}
	ret[j] = '\0';
	return ret;
}

/* Given a directory server entry which represents a map's configuration, set
 * up and populate the map. */
static int
backend_map_config_entry(struct plugin_state *state, Slapi_Entry *e,
			 const char *domain, const char *map)
{
	Slapi_PBlock *pb;
	char **base;
	int i;
	char *entry_filter, *use_entry_filter, *key_attribute, *value_attribute;
	char *use_key_attribute, *use_value_attribute;
	char *use_attrs[3]; /* XXX */
	struct backend_map_entry_cb_data cb_data;

	pb = slapi_pblock_new();
	/* Read the NIS entry search base, entry search filter, and the names
	 * of the key and value attributes. */
	base = slapi_entry_attr_get_charray(e, "base");
	entry_filter = slapi_entry_attr_get_charptr(e, "filter");
	key_attribute = slapi_entry_attr_get_charptr(e, "key");
	value_attribute = slapi_entry_attr_get_charptr(e, "value");
	/* Perform substitutions on the filter, so that it can include the map
	 * name without having to explicitly list it.  We need this because
	 * RFC2307bis actually stores the map name in each entry, so it's
	 * useful to be able to filter on it. */
	use_entry_filter = backend_map_config_filter(entry_filter ?
						     entry_filter :
						     DEFAULT_ENTRY_FILTER,
						     domain, map);
	/* If the key and value attributes aren't set, we'll use compiled-in
	 * defaults. */
	use_key_attribute = key_attribute ?
			    key_attribute :
			    DEFAULT_KEY_ATTRIBUTE;
	use_value_attribute = value_attribute ?
			      value_attribute :
			      DEFAULT_VALUE_ATTRIBUTE;
	/* Now get ready to search for entries which need to be in the map. */
	use_attrs[0] = use_key_attribute; /* XXX */
	use_attrs[1] = use_value_attribute; /* XXX */
	use_attrs[2] = NULL; /* XXX */
	cb_data.state = state;
	cb_data.domain = (char *) domain;
	cb_data.map = (char *) map;
	cb_data.key_attr = use_key_attribute;
	cb_data.value_fmt = use_value_attribute;
	cb_data.filter = use_entry_filter;
	cb_data.bases = base;
	slapi_log_error(SLAPI_LOG_PLUGIN,
			state->plugin_desc->spd_id,
			"initializing map %s in %s (2)\n",
			map, domain);
	map_data_set_map(state, domain, map,
			 backend_copy_cb_data(&cb_data),
			 &backend_free_cb_data);
	map_data_clear_map(state, domain, map);
	/* Search under each base in turn, adding the matching directory
	 * entries to the NIS maps. */
	for (i = 0; (base != NULL) && (base[i] != NULL); i++) {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				state->plugin_desc->spd_id,
				"searching %s for %s\n",
				base[i], use_entry_filter);
		slapi_search_internal_set_pb(pb,
					     base[i],
					     LDAP_SCOPE_SUB,
					     use_entry_filter,
					     use_attrs, 0,
					     NULL,
					     NULL,
					     state->plugin_identity,
					     0);
		slapi_search_internal_callback_pb(pb, &cb_data,
						  NULL,
						  backend_map_entry_cb,
						  NULL);
		slapi_free_search_results_internal(pb);
	}
	/* Clean up. */
	free(use_entry_filter);
	slapi_ch_free_string(&value_attribute);
	slapi_ch_free_string(&key_attribute);
	slapi_ch_free_string(&entry_filter);
	slapi_ch_array_free(base);
	slapi_pblock_destroy(pb);
	return 0;
}

/* Process a map configuration directory entry.  Pull out the domain and map
 * names which are valid for this configuration and configure such a map for
 * each in turn. */
static int
backend_map_config_entry_cb(Slapi_Entry *e, void *callback_data)
{
	char **domains, **maps;
	int i, j, ret;
	struct plugin_state *state;

	state = callback_data;
	domains = slapi_entry_attr_get_charray(e, "domain");
	maps = slapi_entry_attr_get_charray(e, "map");
	for (i = 0; (domains != NULL) && (domains[i] != NULL); i++) {
		for (j = 0; (maps != NULL) && (maps[j] != NULL); j++) {
			slapi_log_error(SLAPI_LOG_PLUGIN,
					state->plugin_desc->spd_id,
					"initializing map %s in %s\n",
					maps[j], domains[i]);
			ret = backend_map_config_entry(state, e,
						       domains[i],
						       maps[j]);
		}
	}
	slapi_ch_array_free(maps);
	slapi_ch_array_free(domains);
	return 0;
}

/* Scan for the list of configured domains and maps. */
void
backend_startup(struct plugin_state *state)
{
	Slapi_PBlock *pb;
	char *attrs = NULL;
	pb = slapi_pblock_new();
	slapi_log_error(SLAPI_LOG_PLUGIN,
			state->plugin_desc->spd_id,
			"searching \"%s\" for maps\n", state->plugin_base);
	slapi_search_internal_set_pb(pb,
				     state->plugin_base,
				     LDAP_SCOPE_ONE,
				     "(objectclass=*)",
				     NULL, 0,
				     NULL,
				     NULL,
				     state->plugin_identity,
				     0);
	slapi_search_internal_callback_pb(pb, state,
					  NULL,
					  backend_map_config_entry_cb,
					  NULL);
	slapi_free_search_results_internal(pb);
	slapi_pblock_destroy(pb);
}

/* Our postoperation callbacks. */

/* Add any map entries which correspond to a directory server entry in this
 * map. */
struct backend_add_entry_cbdata {
	Slapi_PBlock *pb;
	Slapi_Entry *e;
	char *dn;
};

static PRBool
backend_add_entry_cb(const char *domain, const char *map, void *backend_data,
		     void *cbdata_ptr)
{
	Slapi_DN *base_sdn, *entry_sdn;
	Slapi_Filter *filter;
	char *dn, **visited_dn, *key, *value;
	int i;
	struct backend_map_entry_cb_data *data;
	struct backend_add_entry_cbdata *cbdata;

	data = backend_data;
	cbdata = cbdata_ptr;
	dn = cbdata->dn;
	/* Decide if the directory server entry belongs in this map.  That
	 * means that it must be contained by one of the bases of the map. */
	entry_sdn = slapi_sdn_new_ndn_byval(dn);
	if (entry_sdn == NULL) {
		/* XXX */
	} else {
		/* Check each base in turn. */
		for (i = 0;
		     (data->bases != NULL) && (data->bases[i] != NULL);
		     i++) {
			base_sdn = slapi_sdn_new_ndn_byval(data->bases[i]);
			if (base_sdn == NULL) {
				/* XXX */
			} else {
				if (slapi_sdn_issuffix(entry_sdn,
						       base_sdn) != 0) {
					/* The entry is not contained by the
					 * base -- go on to try the next one. */
					slapi_sdn_free(&base_sdn);
					continue;
				}
				/* The entry is contained by the base. */
				slapi_sdn_free(&base_sdn);
				break;
			}
		}
		slapi_sdn_free(&entry_sdn);
		/* If we ran out of bases to check, it doesn't match. */
		if ((data->bases == NULL) || (data->bases[i] == NULL)) {
			return PR_TRUE;
		}
	}
	/* If it's contained by a search base, compare it to the filter. */
	filter = slapi_str2filter(data->filter);
	if (filter == NULL) {
		/* XXX */
	} else {
		if (slapi_filter_test(cbdata->pb, cbdata->e, filter, 0) != 0) {
			/* Didn't match -- return. */
			slapi_filter_free(filter, 1);
			return PR_TRUE;
		}
		slapi_filter_free(filter, 1);
	}
	/* It's contained by the search base and it matches the filter, so add
	 * it to the map. */
	/* Pull out the name of the attribute which holds the key. */
	key = slapi_entry_attr_get_charptr(cbdata->e, data->key_attr);
	/* Pull out the value format string and generate the value. XXX */
	value = slapi_entry_attr_get_charptr(cbdata->e, data->value_fmt);
	/* Pull together the DN of this entry and the others we peeked at. */
	visited_dn = NULL;
	/* If we actually generated a value, then set it for all keys. */
	if ((key != NULL) && (value != NULL)) {
		/* For each key, set the value. */
		slapi_log_error(SLAPI_LOG_PLUGIN,
				data->state->plugin_desc->spd_id,
				"setting domain/map/key/value "
				"\"%s\"/\"%s\"/\"%s\"(\"%s\")=\"%s\"\n",
				domain, map,
				key, dn, value);
		map_data_set_entry(data->state, domain, map,
				   dn, (const char **) visited_dn,
				   -1, key,
				   -1, value);
	} else {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				data->state->plugin_desc->spd_id,
				"no value for %s\n", dn);
		slapi_log_error(SLAPI_LOG_PLUGIN,
				data->state->plugin_desc->spd_id,
				"unsetting domain/map/id"
				"\"%s\"/\"%s\"/(\"%s\")\n",
				data->domain, data->map, dn);
		map_data_unset_entry_id(data->state,
					data->domain, data->map,
					dn);
	}
	slapi_ch_free_string(&value);
	slapi_ch_free_string(&key);
	return PR_TRUE;
}

int
backend_add_cb(Slapi_PBlock *pb)
{
	struct plugin_state *state;
	struct backend_add_entry_cbdata cbdata;

	slapi_pblock_get(pb, SLAPI_PLUGIN_PRIVATE, &state);
	slapi_pblock_get(pb, SLAPI_ADD_TARGET, &cbdata.dn);
	slapi_pblock_get(pb, SLAPI_ADD_ENTRY, &cbdata.e);
	cbdata.pb = pb;
	slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
			"added \"%s\"\n", cbdata.dn);
	/* Add map entries which corresponded to this directory server
	 * entry. */
	if (!map_data_foreach_map(state, NULL, backend_add_entry_cb, &cbdata)) {
		slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
				"error adding map entries corresponding to "
				"\"%s\"\n", cbdata.dn);
	}
	/* If it's a map configuration entry, add and populate the map. XXX */
	return 0;
}

int
backend_modify_cb(Slapi_PBlock *pb)
{
	struct plugin_state *state;
	char *dn, *id;
	slapi_pblock_get(pb, SLAPI_PLUGIN_PRIVATE, &state);
	slapi_pblock_get(pb, SLAPI_TARGET_DN, &dn);
	slapi_pblock_get(pb, SLAPI_TARGET_UNIQUEID, &id);
	slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
			"modified \"%s\" (\"%s\")\n", dn, id);
	return 0;
}

int
backend_modrdn_cb(Slapi_PBlock *pb)
{
	struct plugin_state *state;
	char *dn, *id;
	slapi_pblock_get(pb, SLAPI_PLUGIN_PRIVATE, &state);
	slapi_pblock_get(pb, SLAPI_TARGET_DN, &dn);
	slapi_pblock_get(pb, SLAPI_TARGET_UNIQUEID, &id);
	slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
			"renamed \"%s\" (\"%s\")\n", dn, id);
	return 0;
}

/* Delete any map entries which correspond to a directory server entry in this
 * map. */
static PRBool
backend_delete_entry_cb(const char *domain, const char *map, void *backend_data,
			void *cbdata)
{
	char *dn;
	struct backend_map_entry_cb_data *data;
	data = backend_data;
	dn = cbdata;
	map_data_unset_entry_id(data->state, domain, map, dn);
	return PR_TRUE;
}

/* Called by the server when a directory server entry is deleted. */
int
backend_delete_cb(Slapi_PBlock *pb)
{
	struct plugin_state *state;
	char *dn;
	slapi_pblock_get(pb, SLAPI_PLUGIN_PRIVATE, &state);
	slapi_pblock_get(pb, SLAPI_TARGET_DN, &dn);
	slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
			"deleted \"%s\" (\"%s\")\n", dn);
	/* Remove map entries which corresponded to this directory server
	 * entry. */
	if (!map_data_foreach_map(state, NULL, backend_delete_entry_cb, dn)) {
		slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
				"error removing map entries corresponding to "
				"\"%s\"\n", dn);
	}
	/* If it's a map configuration entry, remove the map. XXX */
	return 0;
}

/* Set our post-op callbacks. */
void
backend_init(Slapi_PBlock *pb, struct plugin_state *state)
{
	slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
			"hooking up postoperation callbacks\n");
	if (slapi_pblock_set(pb, SLAPI_PLUGIN_POST_ADD_FN,
			     backend_add_cb) != 0) {
		slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
				"error hooking up add callback\n");
	}
	if (slapi_pblock_set(pb, SLAPI_PLUGIN_POST_MODIFY_FN,
			     backend_modify_cb) != 0) {
		slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
				"error hooking up modify callback\n");
	}
	if (slapi_pblock_set(pb, SLAPI_PLUGIN_POST_MODRDN_FN,
			     backend_modrdn_cb) != 0) {
		slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
				"error hooking up modrdn callback\n");
	}
	if (slapi_pblock_set(pb, SLAPI_PLUGIN_POST_DELETE_FN,
			     backend_delete_cb) != 0) {
		slapi_log_error(SLAPI_LOG_PLUGIN, state->plugin_desc->spd_id,
				"error hooking up delete callback\n");
	}
}

void *
xmemdup(char *region, int size)
{
	char *ret;
	ret = malloc(size + 1);
	if (ret != NULL) {
		memcpy(ret, region, size);
		ret[size] = '\0';
	}
	return ret;
}
