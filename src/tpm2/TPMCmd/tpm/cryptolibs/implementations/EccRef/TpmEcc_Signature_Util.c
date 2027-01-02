// SPDX-License-Identifier: BSD-2-Clause

// functions shared by multiple signature algorithms
#include "Tpm.h"
#include "private/TpmEcc_Util_fp.h"
#include "private/CryptEccMain_fp.h"
#include "private/CryptEcc.h"
#include "private/TpmEcc_Signature_Util_fp.h"
#include "private/TpmMath_Debug_fp.h"

#include <openssl/crypto.h>  // libtpms added

#if (ALG_ECC && (ALG_ECSCHNORR || ALG_ECDAA))

//*** TpmEcc_SchnorrCalculateS()
// This contains the Schnorr signature (S) computation. It is used by both ECDAA and
// Schnorr signing. The result is computed as: ['s' = 'k' + 'r' * 'd' (mod 'n')]
// where
// 1) 's' is the signature
// 2) 'k' is a random value
// 3) 'r' is the value to sign
// 4) 'd' is the private EC key
// 5) 'n' is the order of the curve
//  Return Type: TPM_RC
//      TPM_RC_NO_RESULT        the result of the operation was zero or 'r' (mod 'n')
//                              is zero
TPM_RC TpmEcc_SchnorrCalculateS(
    Crypt_Int*       bnS,  // OUT: 's' component of the signature
    const Crypt_Int* bnK,  // IN: a random value
    Crypt_Int*       bnR,  // IN: the signature 'r' value
    const Crypt_Int* bnD,  // IN: the private key
    const Crypt_Int* bnN   // IN: the order of the curve
)
{
    // Need a local temp value to store the intermediate computation because product
    // size can be larger than will fit in bnS.
    CRYPT_INT_VAR(bnT1, MAX_ECC_PARAMETER_BYTES * 2 * 8);
    TPM_RC retVal;				// libtpms added
    //
    // Reduce bnR without changing the input value
    CryptoMath_Divide(NULL, bnT1, bnR, bnN);
    if(CryptoMath_IsZero(bnT1))
        ERROR_EXIT(TPM_RC_NO_RESULT);		// libtpms changed
    // compute s = (k + r * d)(mod n)
    // r * d
    if (!CryptoMath_Multiply(bnT1, bnT1, bnD))	// libtpms changed
        ERROR_EXIT(TPM_RC_MEMORY);		// libtpms added; Use RC_MEMORY so caller does not retry forever
    // k + r * d
    CryptoMath_Add(bnT1, bnT1, bnK);
    // k + r * d (mod n)
    CryptoMath_Divide(NULL, bnS, bnT1, bnN);
    retVal = (CryptoMath_IsZero(bnS)) ? TPM_RC_NO_RESULT : TPM_RC_SUCCESS;	// libtpms changed
Exit:						// libtpms added begin
    // bnT1_buf holds k + r * d
    OPENSSL_cleanse(&bnT1_buf, sizeof(bnT1_buf));
    return retVal;				// libtpms added end
}

#endif  // (ALG_ECC && (ALG_ECSCHNORR || ALG_ECDAA))
