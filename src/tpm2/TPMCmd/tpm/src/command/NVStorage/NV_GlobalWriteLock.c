// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "NV_GlobalWriteLock_fp.h"

#if CC_NV_GlobalWriteLock  // Conditional expansion of this file

/*(See part 3 specification)
// Set global write lock for NV index
*/
TPM_RC
TPM2_NV_GlobalWriteLock(NV_GlobalWriteLock_In* in,    // IN: input parameter list
                        NV_GlobalWriteLock_Out* out)  // OUT: Empty
{
    // Neither parameter is referenced in command action
    NOT_REFERENCED(in);
    NOT_REFERENCED(out);

    // Internal Data Update

    // Implementation dependent method of setting the global lock
    return NvSetGlobalLock();
}

#endif  // CC_NV_GlobalWriteLock
