#ifdef HAVE_CONFIG_H
#include "../config.h"
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <nspr.h>
#include <secport.h>
#include <dirsrv/slapi-plugin.h>

#include "stream.h"

struct stream_client_thread_parms {
	int client;
	struct plugin_state *state;
};

static void *
stream_client_thread(void *arg)
{
	int i, fraglen, last, ret, frag_len, record_len;
	int32_t len, nlen;
	char fragment[65536], record[65536];
	struct pollfd pollfd;

	struct stream_client_thread_parms *parms = arg;
	struct plugin_state *state = parms->state;
	int client = parms->client;
	free(parms);

	last = fcntl(client, F_GETFD);
	if ((last == -1) ||
	    (fcntl(client, F_SETFD, last | O_NONBLOCK) == -1)) {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				state->plugin_desc.spd_id,
				"error setting new client connection to be "
				"non-blocking\n");
		close(client);
		client = -1;
		return NULL;
	}
	frag_len = 0;
	record_len = 0;
	while (client != -1) {
		pollfd.fd = client;
		pollfd.events = POLLIN | POLLHUP;
		if (poll(&pollfd, 1, 60 * 1000) > 0) {
			i = read(client, fragment + frag_len,
				 sizeof(fragment) - frag_len);
			switch (i) {
			case -1:
				if (errno == EAGAIN) {
					continue;
				}
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc.spd_id,
						"communication error\n");
				close(client);
				client = -1;
				break;
			case 0:
				slapi_log_error(SLAPI_LOG_PLUGIN,
						state->plugin_desc.spd_id,
						"client closed connection\n");
				close(client);
				client = -1;
				break;
			default:
				frag_len += i;
				break;
			}
			if (frag_len > 4) {
				memcpy(&nlen, fragment, 4);
				len = ntohl(nlen);
				last = ((len >> 31) == 1);
				len &= 0x7fffffff;
				if (frag_len >= len + 4) {
					/* we have a whole fragment */
					memmove(record + record_len,
						fragment + 4, len);
					record_len += len;
					if (last) {
						/* we have a whole record */
						process_request(state, client,
								record,
								record_len);
						record_len = 0;
					}
					memmove(fragment,
						fragment + (len + 4),
						frag_len - (len + 4));
					frag_len -= (len + 4);
				}
			}
		} else {
			slapi_log_error(SLAPI_LOG_PLUGIN,
					state->plugin_desc.spd_id,
					"connection timeout\n");
			close(client);
			client = -1;
		}
	}
	close(client);
	return NULL;
}

void
stream_client_start(struct plugin_state *state, int client)
{
	pthread_t thread;
	struct stream_client_thread_parms *parms;

	parms = malloc(sizeof(*parms));
	if (parms == NULL) {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				state->plugin_desc.spd_id,
				"out of memory\n");
		close(client);
		return;
	}
	parms->client = client;
	parms->state = state;

	if (pthread_create(&thread, NULL, &stream_client_thread, parms) != 0) {
		slapi_log_error(SLAPI_LOG_PLUGIN,
				state->plugin_desc.spd_id,
				"error starting thread\n");
		close(client);
	}
	return;
}
