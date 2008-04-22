#ifndef plugin_h
#define plugin_h

#include <sys/types.h>
#include <pthread.h>

#include <nspr.h>
#include <secport.h>
#include <plarenas.h>
#include <dirsrv/slapi-plugin.h>

struct plugin_state {
	PLArenaPool *arena;
	pthread_t tid;
	char *plugin_base;
	Slapi_ComponentId *plugin_identity;
	Slapi_PluginDesc *plugin_desc;
	int pmap_client_socket;
	int n_listeners;
	struct {
		int fd, port, pf, type;
	} listener[4];
};

#endif
