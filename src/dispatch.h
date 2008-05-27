struct plugin_state;
void *dispatch_thread(void *p);
void dispatch_reply_fragment(struct plugin_state *state, int client,
			     struct sockaddr *client_addr,
			     socklen_t client_addrlen,
			     struct rpc_msg *reply,
			     XDR *reply_xdrs, char *reply_buf,
			     bool_t first_fragment, bool_t last_fragment);
void dispatch_reply(struct plugin_state *state, int client,
		    struct sockaddr *client_addr, socklen_t client_addrlen,
		    struct rpc_msg *reply, XDR *reply_xdrs, char *reply_buf);
