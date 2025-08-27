// SPDX-License-Identifier: BSD-2-Clause

#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

//*** CryptoCommon_EccSelectScheme()
// This function is used by TPM2_ECC_Decrypt and TPM2_ECC_Encrypt.  It sets scheme
// either the input scheme or the key scheme. If they key scheme is not TPM_ALG_NULL
// then the input scheme must be TPM_ALG_NULL or the same as the key scheme. If
// not, then the function returns FALSE.
//  Return Type: BOOL
//      TRUE        'scheme' is set
//      FALSE       'scheme' is not valid (it may have been changed).
BOOL CryptoCommon_EccSelectScheme(OBJECT* key,  //IN: key containing default scheme
                                  TPMT_KDF_SCHEME* scheme  // IN: a decrypt scheme
)
{
    TPMT_KDF_SCHEME* keyScheme = &key->publicArea.parameters.eccDetail.kdf;

    // Get sign object pointer
    if(scheme->scheme == TPM_ALG_NULL)
        *scheme = *keyScheme;
    if(keyScheme->scheme == TPM_ALG_NULL)
        keyScheme = scheme;
    return (
        scheme->scheme != TPM_ALG_NULL
        && (keyScheme->scheme == scheme->scheme
            && keyScheme->details.anyKdf.hashAlg == scheme->details.anyKdf.hashAlg));
}

//*** CryptoCommon_GetCurveSignScheme()
// This function will return a pointer to the scheme of the curve.
const TPMT_ECC_SCHEME* CryptoCommon_GetCurveSignScheme(
    TPM_ECC_CURVE curveId  // IN: The curve selector
)
{
    const TPM_ECC_CURVE_METADATA* curve = CryptoEcc_GetParametersByCurveId(curveId);

    if(curve != NULL)
        return &(curve->sign);
    else
        return NULL;
}