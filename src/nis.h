#ifndef nis_h
#define nis_h

#include <sys/types.h>
#include <sys/socket.h>
#include "plugin.h"

struct dispatch_client_data;
void nis_process_request(struct plugin_state *state,
			 struct dispatch_client_data *cdata,
			 char *request_buf, size_t request_buflen);

#endif
