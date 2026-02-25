/*
 * Redirect to the real NSPR private header.
 *
 * map.c includes <private/prpriv.h> for NSPR thread-local-storage types.
 * Because -I. precedes the NSPR include path, this stub is found first;
 * it then pulls in the genuine header via the NSPR include path.
 */
#ifndef _PRPRIV_STUB_H
#define _PRPRIV_STUB_H

#include <private/pprthred.h>

#endif /* _PRPRIV_STUB_H */
