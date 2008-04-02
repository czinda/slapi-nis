#ifndef portmap_h
#define portmap_h

#include <rpc/xdr.h>

bool_t portmap_register(const char *log_id, int resv_sock,
			int program, int version, int protocol, int port);
bool_t portmap_unregister(const char *log_id,
			  int resv_sock, int program, int version);

#endif
