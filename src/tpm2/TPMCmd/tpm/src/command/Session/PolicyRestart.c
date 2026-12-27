// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "PolicyRestart_fp.h"

#if CC_PolicyRestart  // Conditional expansion of this file

/*(See part 3 specification)
// Restore a policy session to its initial state
*/
TPM_RC
TPM2_PolicyRestart(PolicyRestart_In* in,    // IN: input parameter list
                   PolicyRestart_Out* out)  // OUT: Empty
{
    SESSION* session = SessionGet(in->sessionHandle);
    
    // Out parameter is not referenced in command action
    NOT_REFERENCED(out);

    pAssert_RC(session != NULL);

    // Initialize policy session data
    SessionResetPolicyData(session);

    return TPM_RC_SUCCESS;
}

#endif  // CC_PolicyRestart
