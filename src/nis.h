#ifndef nis_h
#define nis_h

#include "dispatch.h"
struct plugin_state;

struct dispatch_client_data;
void nis_process_request(struct plugin_state *state,
			 char *request_buf, size_t request_buflen,
			 dispatch_reply_fragment *reply_fragment,
			 dispatch_reply *reply,
			 struct dispatch_client_data *cdata,
			 void **continuation_cookie);

#endif
