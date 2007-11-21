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
	Slapi_ComponentId *plugin_identity;
	Slapi_PluginDesc *plugin_desc;
	int resvport;
	int n_listeners;
	int listenfd[4];
	int listenport[4];
	int sock_pf[4];
	int sock_type[4];
};

#endif
