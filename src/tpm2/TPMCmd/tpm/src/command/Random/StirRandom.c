// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "StirRandom_fp.h"

#if CC_StirRandom  // Conditional expansion of this file

/*(See part 3 specification)
// add entropy to the RNG state
*/
TPM_RC
TPM2_StirRandom(StirRandom_In* in,    // IN: input parameter list
                StirRandom_Out* out)  // OUT: Empty
{
    // Out parameter is not referenced in command action
    NOT_REFERENCED(out);
    
    // Internal Data Update
    CryptoRand_Stir(in->inData.t.size, in->inData.t.buffer);

    return TPM_RC_SUCCESS;
}

#endif  // CC_StirRandom
