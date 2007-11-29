#ifdef HAVE_CONFIG_H
#include "../config.h"
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rpc/rpc.h>
#include <rpc/pmap_clnt.h>
#include <rpcsvc/yp_prot.h>

#include "nis.h"
#include "plugin.h"
#include "schema.h"

void
nis_process_request(struct plugin_state *state, int client,
		    struct sockaddr *client_addr, socklen_t client_addrlen,
		    char *request_buf, size_t request_buflen)
{
	XDR request_xdrs, reply_xdrs, auth_xdrs;
	AUTH *request_auth, *reply_auth;
	char reply_buf[64000], auth_buf[64000];
	struct rpc_msg request, reply;
	int superuser, send_reply, auth_flavor, auth_len;
	memset(&request_xdrs, 0, sizeof(request_xdrs));
	memset(&reply_xdrs, 0, sizeof(reply_xdrs));
	memset(&request, 0, sizeof(request));
	memset(&reply, 0, sizeof(reply));
	xdrmem_create(&request_xdrs, request_buf, request_buflen, XDR_DECODE);
	if (xdr_callmsg(&request_xdrs, &request) &&
	    (request.rm_direction == CALL)) {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				state->plugin_desc->spd_id,
				"client request prog=%d,ver=%d,proc=%d\n",
				request.rm_call.cb_prog,
				request.rm_call.cb_vers,
				request.rm_call.cb_proc);
		/* verify the client's creds */
		auth_flavor = request.rm_call.cb_cred.oa_flavor;
		switch (auth_flavor) {
		case AUTH_SYS:
			request_auth = authunix_create_default();
			break;
		case AUTH_NONE:
		default:
			request_auth = authnone_create();
			break;
		}
		if (auth_validate(request_auth, &request.rm_call.cb_cred)) {
			switch (auth_flavor) {
			case AUTH_SYS:
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc->spd_id,
						"validated auth_sys creds\n");
				superuser = 0;
				break;
			default:
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc->spd_id,
						"validated other creds\n");
				superuser = 0;
				break;
			}
		} else {
			slapi_log_error(SLAPI_LOG_PLUGIN,
					state->plugin_desc->spd_id,
					"failed to validate client creds\n");
			superuser = 0;
		}
		auth_destroy(request_auth);
		/* setup authentication for our reply */
		xdrmem_create(&auth_xdrs, auth_buf, sizeof(auth_buf),
			      XDR_ENCODE);
		switch (auth_flavor) {
		case AUTH_SYS:
			reply_auth = authunix_create_default();
			break;
		case AUTH_NONE:
		default:
			reply_auth = authnone_create();
			break;
		}
		auth_marshall(reply_auth, &auth_xdrs);
		auth_destroy(reply_auth);
		auth_len = xdr_getpos(&auth_xdrs);
		xdr_destroy(&auth_xdrs);
		/* fill out the common fields */
		reply.rm_xid = request.rm_xid;
		reply.rm_direction = REPLY;
		send_reply = 1;
		xdrmem_create(&reply_xdrs, reply_buf, sizeof(reply_buf),
			      XDR_ENCODE);
		/* check if the request is meant for us */
		if ((request.rm_direction != CALL) ||
		    (request.rm_call.cb_rpcvers != 2) ||
		    (request.rm_call.cb_prog != YPPROG) ||
		    (request.rm_call.cb_vers != YPVERS)) {
			reply.rm_reply.rp_stat = MSG_DENIED;
			reply.rm_reply.rp_rjct.rj_stat = RPC_MISMATCH;
			xdr_replymsg(&reply_xdrs, &reply);
		} else {
			char domainname[YPMAXDOMAIN], *p = domainname;
			bool_t bool_ret = 1;
			struct ypreq_key req_key;
			struct ypreq_nokey req_nokey;
			struct ypresp_val resp_val;
			struct ypresp_key_val resp_key_val;
			struct ypresp_master resp_master;
			struct ypresp_order resp_order;
			struct ypresp_all resp_all;
			switch (request.rm_call.cb_proc) {
			case YPPROC_NULL:
			case YPPROC_XFR:
			case YPPROC_CLEAR:
				/* do nothing */
				reply.rm_reply.rp_stat = MSG_ACCEPTED;
				reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
				break;
			case YPPROC_DOMAIN:
			case YPPROC_DOMAIN_NONACK:
				/* indicate whether or not we support a
				 * specified domain */
				if (xdr_string(&request_xdrs,
					       &p, sizeof(domainname))) {
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"domain(%s)? ", p);
					reply.rm_reply.rp_stat = MSG_ACCEPTED;
					reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
					bool_ret = schema_supports_domain(p);
					reply.rm_reply.rp_acpt.ar_results.where = &bool_ret;
					reply.rm_reply.rp_acpt.ar_results.proc = xdr_bool;
					if ((request.rm_call.cb_proc == YPPROC_DOMAIN_NONACK) &&
					    (bool_ret == 0)) {
						send_reply = 0;
					}
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"-> %d\n", bool_ret);
				}
				break;
			case YPPROC_MATCH:
				/* match one key */
				if (xdr_ypreq_key(&request_xdrs, &req_key)) {
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"match(%s/%s/%.*s)? ",
							req_key.domain,
							req_key.map,
							(int) req_key.keydat.keydat_len,
							req_key.keydat.keydat_val);
					memset(&resp_val, 0, sizeof(resp_val));
					resp_val.status = YP_TRUE;
					resp_val.valdat.valdat_val = "jimbo:*K*:1234:5678:Leeroy Jenkins:/home/leeroy:/bin/bash";
					resp_val.valdat.valdat_len = strlen(resp_val.valdat.valdat_val);
					reply.rm_reply.rp_stat = MSG_ACCEPTED;
					reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
					reply.rm_reply.rp_acpt.ar_results.where = &resp_val;
					reply.rm_reply.rp_acpt.ar_results.proc = xdr_ypresp_val;
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"-> %d\n",
							resp_val.status);
				}
				break;
			case YPPROC_FIRST:
				/* get first key/val */
				if (xdr_ypreq_nokey(&request_xdrs, &req_nokey)) {
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"first(%s/%s)? ",
							req_nokey.domain,
							req_nokey.map);
					memset(&resp_val, 0, sizeof(resp_val));
					resp_key_val.status = YP_TRUE;
					resp_key_val.keydat.keydat_val = "jimbo";
					resp_key_val.keydat.keydat_len = strlen(resp_key_val.keydat.keydat_val);
					resp_key_val.valdat.valdat_val = "jimbo:*K*:1234:5678:Leeroy Jenkins:/home/leeroy:/bin/bash";
					resp_key_val.valdat.valdat_len = strlen(resp_key_val.valdat.valdat_val);
					reply.rm_reply.rp_stat = MSG_ACCEPTED;
					reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
					reply.rm_reply.rp_acpt.ar_results.where = &resp_key_val;
					reply.rm_reply.rp_acpt.ar_results.proc = xdr_ypresp_key_val;
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"-> %d\n",
							resp_key_val.status);
				}
				break;
			case YPPROC_NEXT:
				/* XXX */
				break;
			case YPPROC_ALL:
				/* get all keys/vals */
				if (xdr_ypreq_nokey(&request_xdrs, &req_nokey)) {
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"all(%s/%s)? ",
							req_nokey.domain,
							req_nokey.map);
					bool_ret = 1;
					reply.rm_reply.rp_stat = MSG_ACCEPTED;
					reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
					reply.rm_reply.rp_acpt.ar_results.where = NULL;
					reply.rm_reply.rp_acpt.ar_results.proc = xdr_void;
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"-> %d\n",
							bool_ret);
				}
				break;
			case YPPROC_MASTER:
				/* get the master */
				if (xdr_ypreq_nokey(&request_xdrs, &req_nokey)) {
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"master(%s/%s)? ",
							req_nokey.domain,
							req_nokey.map);
					memset(&resp_val, 0, sizeof(resp_val));
					resp_master.status = YP_TRUE;
					resp_master.master = "";
					reply.rm_reply.rp_stat = MSG_ACCEPTED;
					reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
					reply.rm_reply.rp_acpt.ar_results.where = &resp_master;
					reply.rm_reply.rp_acpt.ar_results.proc = xdr_ypresp_master;
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"-> %d\n",
							resp_master.status);
				}
				break;
			case YPPROC_ORDER:
				/* get the order */
				if (xdr_ypreq_nokey(&request_xdrs, &req_nokey)) {
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"all(%s/%s)? ",
							req_nokey.domain,
							req_nokey.map);
					memset(&resp_val, 0, sizeof(resp_val));
					resp_order.status = YP_TRUE;
					resp_order.ordernum = 0;
					reply.rm_reply.rp_stat = MSG_ACCEPTED;
					reply.rm_reply.rp_acpt.ar_stat = SUCCESS;
					reply.rm_reply.rp_acpt.ar_results.where = &resp_order;
					reply.rm_reply.rp_acpt.ar_results.proc = xdr_ypresp_order;
					slapi_log_error(SLAPI_LOG_PLUGIN,
							state->plugin_desc->spd_id,
							"-> %d\n", resp_order.status);
				}
				break;
			case YPPROC_MAPLIST:
				break;
			default:
				reply.rm_reply.rp_stat = MSG_DENIED;
				reply.rm_reply.rp_rjct.rj_stat = RPC_MISMATCH;
				break;
			}
			if (send_reply) {
				if (reply.rm_reply.rp_stat == MSG_ACCEPTED) {
					struct opaque_auth oa;
					oa.oa_flavor = auth_flavor;
					oa.oa_base = auth_buf;
					oa.oa_length = auth_len;
					reply.rm_reply.rp_acpt.ar_verf = oa;
				}
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc->spd_id,
						"encoding reply\n");
				if (client_addr != NULL) {
					xdr_replymsg(&reply_xdrs, &reply);
					sendto(client,
					       reply_buf,
					       xdr_getpos(&reply_xdrs),
					       0, client_addr, client_addrlen);
				} else {
					uint32_t len;
					if (request.rm_call.cb_proc == YPPROC_ALL) {
						resp_key_val.status = YP_TRUE;
						resp_key_val.keydat.keydat_val = "jimbo";
						resp_key_val.keydat.keydat_len = strlen(resp_key_val.keydat.keydat_val);
						resp_key_val.valdat.valdat_val = "jimbo:*K*:1234:5678:Leeroy Jenkins:/home/leeroy:/bin/bash";
						resp_key_val.valdat.valdat_len = strlen(resp_key_val.valdat.valdat_val);

						xdr_setpos(&reply_xdrs, 4);
						xdr_replymsg(&reply_xdrs, &reply);
						bool_ret = 1;
						xdr_bool(&reply_xdrs, &bool_ret);
						xdr_ypresp_key_val(&reply_xdrs,
								   &resp_key_val);
						xdr_bool(&reply_xdrs, &bool_ret);
						xdr_ypresp_key_val(&reply_xdrs,
								   &resp_key_val);
						len = htonl(xdr_getpos(&reply_xdrs) - 4);
						memcpy(reply_buf, &len, 4);
						slapi_log_error(SLAPI_LOG_PLUGIN,
								state->plugin_desc->spd_id,
								"sending %d bytes\n",
								xdr_getpos(&reply_xdrs));
						send(client, reply_buf,
						     xdr_getpos(&reply_xdrs), 0);
						xdr_setpos(&reply_xdrs, 4);
						bool_ret = 1;
						xdr_bool(&reply_xdrs, &bool_ret);
						xdr_ypresp_key_val(&reply_xdrs,
								   &resp_key_val);
						bool_ret = 0;
						xdr_bool(&reply_xdrs, &bool_ret);
						len = htonl((xdr_getpos(&reply_xdrs) - 4) | 0x80000000);
						memcpy(reply_buf, &len, 4);
						slapi_log_error(SLAPI_LOG_PLUGIN,
								state->plugin_desc->spd_id,
								"sending %d bytes\n",
								xdr_getpos(&reply_xdrs));
						send(client, reply_buf,
						     xdr_getpos(&reply_xdrs), 0);
					}
				}
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc->spd_id,
						"sent reply\n");
			} else {
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc->spd_id,
						"suppressed reply\n");
			}
		}
		xdr_destroy(&reply_xdrs);
	}
	xdr_destroy(&request_xdrs);
}
