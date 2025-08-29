
#ifndef _ECC_OSSL_ECC_FUNCTIONS_H
#define _ECC_OSSL_ECC_FUNCTIONS_H

#include "EccOssl/EccOssl_fp.h"

static inline TPM_RC TpmEcc_SignEcdsa(
    Crypt_Int*            bnR,   // OUT: 'r' component of the signature
    Crypt_Int*            bnS,   // OUT: 's' component of the signature
    const Crypt_EccCurve* E,     // IN: the curve used in the signature
                                 //     process
    Crypt_Int*          bnD,     // IN: private signing key
    const TPM2B_DIGEST* digest,  // IN: the digest to sign
    RAND_STATE*         rand     // IN: used in debug of signing
)
{
    return TpmEcc_SignEcdsaOssl(bnR, bnS, E, bnD, digest, rand);
}

static inline TPM_RC TpmEcc_ValidateSignatureEcdsa(
    Crypt_Int*            bnR,  // IN: 'r' component of the signature
    Crypt_Int*            bnS,  // IN: 's' component of the signature
    const Crypt_EccCurve* E,    // IN: the curve used in the signature
                                //     process
    const Crypt_Point*  ecQ,    // IN: the public point of the key
    const TPM2B_DIGEST* digest  // IN: the digest that was signed
)
{
    return TpmEcc_ValidateSignatureEcdsaOssl(bnR, bnS, E, ecQ, digest);
}

#endif
