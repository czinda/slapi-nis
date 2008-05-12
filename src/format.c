#include <sys/types.h>
#include <stdlib.h>
#include "format.h"

void
format_free_data(char *data)
{
	if (data != NULL) {
		free(data);
	}
}

void
format_free_ndn_list(char **ndn_list)
{
	if (ndn_list != NULL) {
		free(ndn_list);
	}
}

static char *
format_format(Slapi_PBlock *pb, Slapi_Entry *e, const char *fmt,
	      char ***visited_ndns)
{
	char **values, *ret;
	int count;
	values = slapi_entry_attr_get_charray(e, fmt);
	for (count = 0; (values != NULL) && (values[count] != NULL); count++) {
		continue;
	}
	if (count == 1) {
		ret = strdup(values[0]);
	} else {
		ret = NULL;
	}
	slapi_ch_array_free(values);
	return ret;
}

char *
format_get_data(Slapi_PBlock *pb, Slapi_Entry *e, const char *fmt,
		char ***visited_ndns)
{
	Slapi_PBlock *local_pb;
	char ***ndn_list, **local_ndn_list, *ret;

	if (visited_ndns != NULL) {
		ndn_list = visited_ndns;
	} else {
		ndn_list = &local_ndn_list;
		local_ndn_list = NULL;
	}

	if (pb == NULL) {
		local_pb = slapi_pblock_new();
		pb = local_pb;
	} else {
		local_pb = NULL;
	}

	ret = format_format(pb, e, fmt, ndn_list);

	if (pb == local_pb) {
		slapi_pblock_destroy(local_pb);
	}
	if (ndn_list == &local_ndn_list) {
		format_free_ndn_list(local_ndn_list);
	}

	return ret;
}
