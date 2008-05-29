#ifdef HAVE_CONFIG_H
#include "../config.h"
#endif

#include <string.h>

#define DEFAULT_ENTRY_FILTER "(&(nisMapName=%m)(objectClass=nisObject))"
#define DEFAULT_KEY_FORMAT "%{cn}"
#define DEFAULT_VALUE_FORMAT "%{nisMapEntry}"

static struct configuration {
	char *map, *filter, *key_format, *value_format;
} config[] = {
	{"passwd.byname",
	 "(objectClass=posixAccount)",
	 "%{uid}",
	 "%{uid}:%regmatch(\"userPassword\",\"^{CRYPT}.............*\",\"*\"):%{uidNumber}:%{gidNumber}:%{gecos:-%{cn}}:%{homeDirectory:-/}:%{loginShell:-}"},
	{"passwd.bynumber",
	 "(objectClass=posixAccount)",
	 "%{uidNumber}",
	 "%{uid}:%regmatch(\"userPassword\",\"^{CRYPT}.............*\",\"*\"):%{uidNumber}:%{gidNumber}:%{gecos:-%{cn}}:%{homeDirectory:-/}:%{loginShell:-}"},
	{"group.byname",
	 "(objectClass=posixGroup)",
	 "%{cn}",
	 "%{cn}:%regmatch(\"userPassword\",\"^{CRYPT}.............*\",\"*\"):%{gidNumber}:%list(\",\",\"memberUid\")"},
	{"group.bynumber",
	 "(objectClass=posixGroup)",
	 "%{gidNumber}",
	 "%{cn}:%regmatch(\"userPassword\",\"^{CRYPT}.............*\",\"*\"):%{gidNumber}:%list(\",\",\"memberUid\")"},
};

void
defaults_get_map_config(const char *mapname,
			const char **filter,
			const char **key_format,
			const char **value_format)
{
	unsigned int i;
	*filter = DEFAULT_ENTRY_FILTER;
	*key_format = DEFAULT_KEY_FORMAT;
	*value_format = DEFAULT_VALUE_FORMAT;
	for (i = 0; i < sizeof(config) / sizeof(config[0]); i++) {
		if (strcmp(mapname, config[i].map) == 0) {
			*filter = config[i].filter;
			*key_format = config[i].key_format;
			*value_format = config[i].value_format;
			break;
		}
	}
}
