#ifndef nis_h
#define nis_h

#include <sys/types.h>
#include <sys/socket.h>
#include "plugin.h"

void nis_process_request(struct plugin_state *state, int client,
			 struct sockaddr *client_addr, socklen_t client_addrlen,
			 char *request_buf, size_t request_buflen);

#endif
