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

static int
backend_map_config_entry_cb(Slapi_Entry *e, void *callback_data)
{
	return 0;
}

void
backend_init(struct plugin_state *state)
{
	Slapi_PBlock *pb;
	pb = slapi_pblock_new();
	slapi_search_internal_set_pb(pb,
				     "cn=NIS Server, cn=Plugins, cn=config",
				     LDAP_SCOPE_ONE,
				     NULL,
				     NULL, 0,
				     NULL,
				     state->plugin_desc->spd_id,
				     state->plugin_identity,
				     0);
	slapi_search_internal_callback_pb(pb, NULL,
					  NULL,
					  backend_map_config_entry_cb,
					  NULL);
	slapi_pblock_destroy(pb);
}
