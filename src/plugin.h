#ifndef plugin_h
#define plugin_h

struct plugin_state {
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
