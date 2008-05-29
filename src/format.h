#ifndef defaults_h
#define defaults_h
struct slapi_pblock;
struct slapi_entry;
struct plugin_state;
void format_free_data(char *data);
void format_free_ndn_list(char **ndn_list);
char *format_get_data(struct plugin_state *state,
		      struct slapi_pblock *pb, struct slapi_entry *e,
		      const char *fmt, char ***visited_ndn_list);
#endif
