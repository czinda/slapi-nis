/* Initialize maps. */
struct plugin_state;
struct slapi_pblock;
void backend_startup(struct plugin_state *state);
void backend_init(struct slapi_pblock *pb, struct plugin_state *state);
void *xmemdup(char *region, int size);
