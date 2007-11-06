#ifdef HAVE_CONFIG_H
#include "../config.h"
#endif

#include <sys/types.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <dirsrv/slapi-plugin.h>

#define PACKAGE_VERSION "0.0"


/* the module initialization function */
static Slapi_PluginDesc
my_plugin_desc = {
	.spd_id = "my-plugin",
	.spd_vendor = "hamdingers.org",
	.spd_version = PACKAGE_VERSION,
	.spd_description = "sample plugin",
};

/* Set up the plugin. */
static int
start(Slapi_PBlock *pb)
{
	return 0;
}

/* Prepare for shutdown. */
static int
cleanup(Slapi_PBlock *pb)
{
	return 0;
}

int
my_init_function(Slapi_PBlock *pb)
{
	slapi_pblock_set(pb, SLAPI_PLUGIN_VERSION, SLAPI_PLUGIN_VERSION_03);
	slapi_pblock_set(pb, SLAPI_PLUGIN_DESCRIPTION, &my_plugin_desc);
	slapi_pblock_set(pb, SLAPI_PLUGIN_START_FN, &start);
	slapi_pblock_set(pb, SLAPI_PLUGIN_CLEANUP_FN, &cleanup);
	slapi_log_error(SLAPI_LOG_PLUGIN, "my_init_function", "plugin registered\n");
	return 0;
}
