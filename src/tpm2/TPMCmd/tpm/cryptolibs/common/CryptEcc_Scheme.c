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
                                  TPMT_KDF_SCHEME* scheme  // IN/OUT: a decrypt scheme
)
{
    TPMT_KDF_SCHEME* keyScheme = &key->publicArea.parameters.eccDetail.kdf;

    // If the input scheme is NULL, just return the key scheme.
    if(scheme->scheme == TPM_ALG_NULL)
    {
        *scheme = *keyScheme;
        return TRUE;
    }

    // If the key scheme is NULL, just return the provided scheme unmodified.
    if(keyScheme->scheme == TPM_ALG_NULL)
    {
        return TRUE;
    }

    // If both the input scheme and the key scheme are not NULL, ensure they are
    // the same.
    if(scheme->scheme != keyScheme->scheme)
    {
        return FALSE;
    }
    switch(scheme->scheme)
    {
#if ALG_MGF1
        case TPM_ALG_MGF1:
            return scheme->details.mgf1.hashAlg == keyScheme->details.mgf1.hashAlg;
#endif  // ALG_MGF1
#if ALG_KDF1_SP800_56A
        case TPM_ALG_KDF1_SP800_56A:
            return scheme->details.kdf1_sp800_56a.hashAlg
                   == keyScheme->details.kdf1_sp800_56a.hashAlg;
#endif  // ALG_KDF1_SP800_56A
#if ALG_KDF2
        case TPM_ALG_KDF2:
            return scheme->details.kdf2.hashAlg == keyScheme->details.kdf2.hashAlg;
#endif  // ALG_KDF2
#if ALG_KDF1_SP800_108
        case ALG_KDF1_SP800_108:
            return scheme->details.kdf1_sp800_108.hashAlg
                   == keyScheme->details.kdf1_sp800_108.hashAlg;
#endif  // ALG_KDF1_SP800_108
        default:
            // Unsupported KDF scheme for ECC_Encrypt
            return FALSE;
    }

    return TRUE;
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
