// SPDX-License-Identifier: BSD-2-Clause

#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

//*** CryptoCommon_RsaSelectScheme()
// This function is used by TPM2_RSA_Decrypt and TPM2_RSA_Encrypt.  It sets up
// the rules to select a scheme between input and object default.
// This function assume the RSA object is loaded.
// If a default scheme is defined in object, the default scheme should be chosen,
// otherwise, the input scheme should be chosen.
// In the case that both the object and 'scheme' are not TPM_ALG_NULL, then
// if the schemes are the same, the input scheme will be chosen.
// if the scheme are not compatible, a NULL pointer will be returned.
//
// The return pointer may point to a TPM_ALG_NULL scheme.
TPMT_RSA_DECRYPT* CryptoCommon_RsaSelectScheme(
    TPMI_DH_OBJECT    rsaHandle,  // IN: handle of an RSA key
    TPMT_RSA_DECRYPT* scheme      // IN: a sign or decrypt scheme
)
{
    OBJECT*           rsaObject;
    TPMT_RSA_SCHEME*  keyScheme;
    TPMT_RSA_DECRYPT* retVal = NULL;

    // Get sign object pointer
    rsaObject = HandleToObject(rsaHandle);
    keyScheme = &rsaObject->publicArea.parameters.rsaDetail.scheme;

    // if the default scheme of the object is TPM_ALG_NULL, then select the
    // input scheme
    if(keyScheme->scheme == TPM_ALG_NULL)
    {
        retVal = scheme;
    }
    // if the object scheme is not TPM_ALG_NULL and the input scheme is
    // TPM_ALG_NULL, then select the default scheme of the object.
    else if(scheme->scheme == TPM_ALG_NULL)
    {
        // if input scheme is NULL
        retVal = (TPMT_RSA_DECRYPT*)keyScheme;
    }
    // get here if both the object scheme and the input scheme are
    // not TPM_ALG_NULL. Need to ensure that they are the same.
    else if(keyScheme->scheme == scheme->scheme)
    {
        switch(keyScheme->scheme)
        {
            case TPM_ALG_NULL:
                // Nothing else to compare.
                break;
#if ALG_RSAES
            case TPM_ALG_RSAES:
                // Nothing else to compare.
                break;
#endif  // ALG_RSAES
#if ALG_OAEP
            case TPM_ALG_OAEP:
                if(keyScheme->details.oaep.hashAlg != scheme->details.oaep.hashAlg)
                {
                    return NULL;
                }
                break;
#endif  // ALG_OAEP
            default:
                // Unsupported RSA scheme.
                return NULL;
        }
        retVal = scheme;
    }
    // two different, incompatible schemes specified will return NULL
    return retVal;
}
