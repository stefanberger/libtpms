// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "SelfTest_fp.h"

#if CC_SelfTest  // Conditional expansion of this file

/*(See part 3 specification)
// perform a test of TPM capabilities
*/
//  Return Type: TPM_RC
//      TPM_RC_CANCELED             the command was canceled (some incremental
//                                  process may have been made)
//      TPM_RC_TESTING              self test in process
TPM_RC
TPM2_SelfTest(SelfTest_In* in,    // IN: input parameter list
              SelfTest_Out* out)  // OUT: Empty
{
    // Command Output

    // Out parameter is not referenced in command action
    NOT_REFERENCED(out);
    
    // Call self test function in crypt module
    return CryptoCommon_SelfTest(in->fullTest);
}

#endif  // CC_SelfTest
