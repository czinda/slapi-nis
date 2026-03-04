/*
 * Stubs for all external symbols required by map.c that are not part of the
 * C standard library.  Grouped into three sections:
 *
 *   1. NSPR primitives   – PR_AtomicSet is provided by libnspr4; only the
 *                         custom PR_MyThreadId wrapper (from back-shr.c) is
 *                         implemented here using real NSPR thread APIs.
 *   2. SLAPI functions   – slapi_log_error, slapi_pblock_new/destroy
 *   3. Monitor functions – back-shr.c thread-local lock-state tracking,
 *                         stubbed to return MAP_MONITOR_DISABLED so that the
 *                         locking functions in map.c fall back to simple
 *                         PRRWLock calls.
 *   4. wrap_* functions  – implemented with NSPR PRRWLock so that map_init
 *                         and the lock/unlock helpers actually work.
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Real NSPR headers – types, atomics, thread identity, rwlocks. */
#include <prtypes.h>
#include <pratom.h>
#include <prthread.h>
#include <prrwlock.h>
/* PR_GetThreadID lives in the private NSPR API.  Use the same header as
 * map.c (<private/prpriv.h>) so that distributions that organise private
 * NSPR headers differently do not need a different path for this file. */
#include <private/prpriv.h>

/* Pull in the same stub header that map.c sees. */
#include "slapi-plugin.h"

/* back-shr.h constants and declarations needed by the monitor stubs. */
#include "../back-shr.h"

/* wrap.h for the wrapped_rwlock struct definition. */
#include "../wrap.h"

/* =========================================================================
 * 1. NSPR primitives
 *
 * PR_AtomicSet is provided by libnspr4 – no stub needed.
 *
 * PR_MyThreadId is a project-local helper (defined in back-shr.c in the
 * real build) that returns a numeric thread identifier.  It is only called
 * from DEBUG_MAP_LOCK paths (compiled out when DEBUG_MAP_LOCK == 0), but
 * the linker still requires a definition.
 * ========================================================================= */

unsigned int
PR_MyThreadId(void)
{
	PRThread *thr = PR_GetCurrentThread();
	return PR_GetThreadID(thr);
}

/* =========================================================================
 * 2. SLAPI function stubs
 * ========================================================================= */

/* Controls whether slapi_log_error writes to stderr.  Tests may set this to
 * 0 to suppress noise, or leave it at 1 to see all log output. */
int test_verbose_logging = 0;

void
slapi_log_error(int level, const char *subsystem, const char *fmt, ...)
{
	(void)level;
	if (test_verbose_logging) {
		va_list ap;
		fprintf(stderr, "[%s] ", subsystem ? subsystem : "?");
		va_start(ap, fmt);
		vfprintf(stderr, fmt, ap);
		va_end(ap);
	}
}

/* map_init passes pblocks through as opaque handles; map.c itself does not
 * dereference them.  This stub always returns the address of the same static
 * struct.  It is safe only as long as slapi_pblock_new() is never called
 * concurrently: all callers in the test suite run from the main thread only.
 * If a future MT test causes a worker thread to reach slapi_pblock_new() the
 * stub must be replaced with a per-call allocation. */
static struct slapi_pblock dummy_pblock;

Slapi_PBlock *
slapi_pblock_new(void)
{
	return &dummy_pblock;
}

void
slapi_pblock_destroy(Slapi_PBlock *pb)
{
	(void)pb;
}

/* Declared in back-shr.h but never called from map.c during tests. */
int
slapi_pblock_get(Slapi_PBlock *pb, int arg, void *value)
{
	(void)pb; (void)arg; (void)value;
	return -1;
}

/* =========================================================================
 * 3. Monitor function stubs  (normally in back-shr.c)
 *
 * By default rw_monitor_enabled() returns MAP_MONITOR_DISABLED so that
 * existing tests exercise only the simple PRRWLock code paths.  Call
 * test_monitor_enable() before a test that needs to exercise the full
 * thread-local state machine in map_rdlock / map_wrlock / map_unlock,
 * and test_monitor_disable() afterwards.  The TLS implementation mirrors
 * back-shr.c: one PRUintn key per logical value (status, count), with
 * malloc-allocated int cells freed on thread exit or key replacement.
 * ========================================================================= */

void
init_map_lock(void)
{
	/* no-op: the PRRWLock is created by wrap_new_rwlock() */
}

static PRUintn monitor_status_key;
static PRUintn monitor_count_key;
static int     monitor_keys_init = 0;
/* Accessed as a boolean from map_rdlock/map_wrlock, which are called by
 * worker threads during MT tests.  Use a PRInt32 + NSPR atomics (same
 * pattern as call_level) so that a future test that enables the monitor
 * and then spawns workers does not have a data race on this flag. */
static PRInt32 monitor_enabled   = 0;

static void
monitor_tls_free(void *p)
{
	free(p);
}

/* Enable the thread-local monitor.  Resets any TLS state left from a
 * previous test: PR_SetThreadPrivate calls the destructor on a non-NULL
 * old value, so this also frees any allocation from the prior run.
 *
 * MUST be called from the main thread only, before any worker threads are
 * spawned.  monitor_keys_init is a plain int with no atomic protection; a
 * concurrent call from a worker thread would race on the check-then-set.
 * Similarly, test_monitor_disable must be called after all workers have
 * joined. */
void
test_monitor_enable(void)
{
	if (!monitor_keys_init) {
		PR_NewThreadPrivateIndex(&monitor_status_key, monitor_tls_free);
		PR_NewThreadPrivateIndex(&monitor_count_key,  monitor_tls_free);
		monitor_keys_init = 1;
	}
	PR_AtomicSet(&monitor_enabled, 1);
	PR_SetThreadPrivate(monitor_status_key, NULL);
	PR_SetThreadPrivate(monitor_count_key,  NULL);
}

void
test_monitor_disable(void)
{
	/* Free any TLS cells still held by this thread.  NSPR does not
	 * automatically call thread-private destructors when the main thread
	 * exits via return, so without this the allocations from the last
	 * monitor test are permanently lost. */
	if (monitor_keys_init) {
		PR_SetThreadPrivate(monitor_status_key, NULL);
		PR_SetThreadPrivate(monitor_count_key,  NULL);
	}
	PR_AtomicSet(&monitor_enabled, 0);
}

/* Return a pointer to the thread-private int for key, allocating and
 * zero-initialising it on first access by this thread. */
static int *
monitor_tls_get(PRUintn key)
{
	int *p = (int *) PR_GetThreadPrivate(key);
	if (p == NULL) {
		p = (int *) calloc(1, sizeof(int));
		PR_SetThreadPrivate(key, (void *) p);
	}
	return p;
}

int
rw_monitor_enabled(void)
{
	return PR_AtomicAdd(&monitor_enabled, 0) ? MAP_MONITOR_ENABLED : MAP_MONITOR_DISABLED;
}

int
get_plugin_monitor_status(void)
{
	if (!PR_AtomicAdd(&monitor_enabled, 0))
		return MAP_RWLOCK_FREE;
	return *monitor_tls_get(monitor_status_key);
}

void
set_plugin_monitor_status(int lock_status)
{
	if (!PR_AtomicAdd(&monitor_enabled, 0))
		return;
	*monitor_tls_get(monitor_status_key) = lock_status;
}

int
get_plugin_monitor_count(void)
{
	if (!PR_AtomicAdd(&monitor_enabled, 0))
		return 0;
	return *monitor_tls_get(monitor_count_key);
}

void
set_plugin_monitor_count(int lock_count)
{
	if (!PR_AtomicAdd(&monitor_enabled, 0))
		return;
	*monitor_tls_get(monitor_count_key) = lock_count;
}

/* Declared as an extern global in back-shr.h. */
Slapi_DN **ignored_containers_sdn = NULL;

/* =========================================================================
 * 4.  wrap_* implementations using NSPR PRRWLock
 * ========================================================================= */

struct wrapped_rwlock {
	PRRWLock *rwlock;
};

struct wrapped_rwlock *
wrap_new_rwlock(void)
{
	struct wrapped_rwlock *rwlock;
	rwlock = malloc(sizeof(*rwlock));
	if (rwlock == NULL) {
		return NULL;
	}
	rwlock->rwlock = PR_NewRWLock(PR_RWLOCK_RANK_NONE, "map-rwlock");
	if (rwlock->rwlock == NULL) {
		free(rwlock);
		return NULL;
	}
	return rwlock;
}

void
wrap_free_rwlock(struct wrapped_rwlock *rwlock)
{
	if (rwlock != NULL) {
		PR_DestroyRWLock(rwlock->rwlock);
		free(rwlock);
	}
}

int
wrap_rwlock_rdlock(struct wrapped_rwlock *rwlock)
{
	PR_RWLock_Rlock(rwlock->rwlock);
	return 0;
}

int
wrap_rwlock_wrlock(struct wrapped_rwlock *rwlock)
{
	PR_RWLock_Wlock(rwlock->rwlock);
	return 0;
}

int
wrap_rwlock_unlock(struct wrapped_rwlock *rwlock)
{
	PR_RWLock_Unlock(rwlock->rwlock);
	return 0;
}

/* Call-level counter – only used inside DEBUG_MAP_LOCK paths, but
 * declared as a PRInt32 and accessed via NSPR atomics so that it is
 * race-free if any future caller invokes these functions from a
 * worker thread (pratom.h is already included). */
static PRInt32 call_level = 0;

int
wrap_get_call_level(void)
{
	return (int)PR_AtomicAdd(&call_level, 0);
}

int
wrap_inc_call_level(void)
{
	return (int)PR_AtomicIncrement(&call_level);
}

int
wrap_dec_call_level(void)
{
	return (int)PR_AtomicDecrement(&call_level);
}
