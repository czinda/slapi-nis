#include <dirsrv/slapi-plugin.h>
void format_free_data(char *data);
void format_free_ndn_list(char **ndn_list);
char *format_get_data(Slapi_PBlock *pb, Slapi_Entry *e, const char *fmt,
		      char ***visited_ndn_list);
