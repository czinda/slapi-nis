#ifndef dispatch_h
#define dispatch_h
struct plugin_state;
struct dispatch_client_data;
void *dispatch_thread(void *p);
typedef bool_t (dispatch_reply_fragment)(struct plugin_state *state,
					 struct dispatch_client_data *cdata,
					 struct rpc_msg *reply,
					 XDR *reply_xdrs, char *reply_buf,
					 bool_t first_fragment,
					 bool_t last_fragment);
typedef bool_t (dispatch_reply)(struct plugin_state *state,
			        struct dispatch_client_data *cdata,
			        struct rpc_msg *reply,
			        XDR *reply_xdrs, char *reply_buf);
#endif
