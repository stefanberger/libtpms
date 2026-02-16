// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "MAC_fp.h"

#if CC_MAC  // Conditional expansion of this file

/*(See part 3 specification)
// Compute MAC on a data buffer
*/
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES       key referenced by 'handle' is a restricted key
//      TPM_RC_KEY              'handle' does not reference a signing key
//      TPM_RC_TYPE             key referenced by 'handle' is not an HMAC key
//      TPM_RC_VALUE           'hashAlg' is not compatible with the hash algorithm
//                              of the scheme of the object referenced by 'handle'
TPM_RC
TPM2_MAC(MAC_In*  in,  // IN: input parameter list
         MAC_Out* out  // OUT: output parameter list
)
{
    OBJECT*      keyObject;
    HMAC_STATE   state;
    TPMT_PUBLIC* publicArea;
    TPM_RC       result;
    TPM2B*       sensitiveBuffer;

    // Input Validation
    // Get MAC key object and public area pointers
    keyObject = HandleToObject(in->handle);
    pAssert_RC(keyObject != NULL);
    publicArea = &keyObject->publicArea;

    switch(keyObject->sensitive.sensitiveType)
    {
#  if ALG_KEYEDHASH
        case TPM_ALG_KEYEDHASH:
            sensitiveBuffer = &keyObject->sensitive.sensitive.bits.b;
            break;
#  endif  // ALG_KEYEDHASH
#  if ALG_SYMCIPHER
        case TPM_ALG_SYMCIPHER:
            sensitiveBuffer = &keyObject->sensitive.sensitive.sym.b;
            break;
#  endif  // ALG_SYMCIPHER
        default:
            // Trying to create a MAC with an unsupported type of object.
            return TPM_RCS_TYPE + RC_MAC_handle;
    }

    // If the key is not able to do a MAC, indicate that the handle selects an
    // object that can't do a MAC
    result = CryptoCommon_SelectMac(publicArea, &in->inScheme);
    if(result == TPM_RCS_TYPE)
        return TPM_RCS_TYPE + RC_MAC_handle;
    // If there is another error type, indicate that the scheme and key are not
    // compatible
    if(result != TPM_RC_SUCCESS)
        return RcSafeAddToResult(result, RC_MAC_inScheme);
    // Make sure that the key is not restricted
    if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, restricted))
        return TPM_RCS_ATTRIBUTES + RC_MAC_handle;
    // and that it is a signing key
    if(!IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, sign))
        return TPM_RCS_KEY + RC_MAC_handle;
    // Command Output
    out->outMAC.t.size = CryptoHash_MacStart(
        &state, &publicArea->parameters, in->inScheme, sensitiveBuffer);
    // If the mac can't start, treat it as a fatal error
    if(out->outMAC.t.size == 0)
        return TPM_RC_FAILURE;
    CryptoCommon_DigestUpdate2B(&state.hashState, &in->buffer.b);
    // If the MAC result is not what was expected, it is a fatal error
    if(CryptoCommon_HmacEnd2B(&state, &out->outMAC.b) != out->outMAC.t.size)
        return TPM_RC_FAILURE;
    return TPM_RC_SUCCESS;
}

#endif  // CC_MAC
