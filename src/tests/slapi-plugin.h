/*
 * Minimal stub of slapi-plugin.h for unit testing map.c without a real
 * Directory Server installation.  NSPR primitive types and PR_AtomicSet
 * are pulled from the real NSPR headers; only the SLAPI-specific types
 * and functions are stubbed here.
 */
#ifndef _SLAPI_PLUGIN_STUB_H
#define _SLAPI_PLUGIN_STUB_H

/* Real NSPR type and atomic-operation headers. */
#include <prtypes.h>
#include <pratom.h>
#include <prthread.h>
#include <prrwlock.h>

/* ---- bool_t (normally from wrap.h, needed here first) ---- */
#ifndef bool_t
#include <stdint.h>
typedef int32_t bool_t;
#endif
#ifndef FALSE
#define FALSE (0)
#endif
#ifndef TRUE
#define TRUE  (1)
#endif

/* ---- SLAPI / LDAP types ---- */
/* slapi_pblock must be a complete type so that stubs can declare a static
 * instance to return as a non-NULL sentinel from slapi_pblock_new(). */
struct slapi_pblock { int dummy; };
typedef struct slapi_pblock    Slapi_PBlock;
typedef struct slapi_dn        Slapi_DN;
typedef struct slapi_entry     Slapi_Entry;
typedef struct slapi_value     Slapi_Value;
typedef struct slapi_valueset  Slapi_ValueSet;
typedef struct slapi_task      Slapi_Task;
typedef struct slapi_componentid Slapi_ComponentId;

typedef struct {
	const char *spd_id;
	const char *spd_description;
	const char *spd_vendor;
	const char *spd_version;
} Slapi_PluginDesc;

/* ---- SLAPI log levels ---- */
#define SLAPI_LOG_FATAL   0
#define SLAPI_LOG_PLUGIN  1
#define SLAPI_LOG_INFO    2
#define SLAPI_LOG_TRACE   3

/* ---- SLAPI pblock keys (used only in back-shr.c which we do not compile) ---- */
#define SLAPI_PLUGIN_IDENTITY 200

/* ---- SLAPI function declarations ---- */
void slapi_log_error(int level, const char *subsystem, const char *fmt, ...);
Slapi_PBlock *slapi_pblock_new(void);
void slapi_pblock_destroy(Slapi_PBlock *pb);

/* Stubs declared so that wrap.h and backend.h compile; none are called by
 * map.c during testing. */
int slapi_pblock_get(Slapi_PBlock *pb, int arg, void *value);
Slapi_DN *slapi_sdn_new_dn_byval(const char *dn);
void slapi_sdn_free(Slapi_DN **sdn);
void slapi_entry_free(Slapi_Entry *e);
int slapi_vattr_values_get(Slapi_Entry *e, char *type, Slapi_ValueSet **results,
			   int *type_name_disposition, char **actual_type_name,
			   int flags, int *buffer_flags);
int slapi_valueset_first_value(Slapi_ValueSet *vs, Slapi_Value **v);
const char *slapi_value_get_string(Slapi_Value *value);
void slapi_vattr_values_free(Slapi_ValueSet **value, char **actual_type_name,
			     int flags);

#endif /* _SLAPI_PLUGIN_STUB_H */
