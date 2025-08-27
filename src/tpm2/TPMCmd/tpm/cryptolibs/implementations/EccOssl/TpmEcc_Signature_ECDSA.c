// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "EccLibPrivate.h"
#include <private/CryptEcc.h>
#include <private/CryptEccMain_fp.h>
#include "TpmEcc_Signature_ECDSA_fp.h"
#include "TpmMath_Debug_fp.h"
#include "TpmMath_Util_fp.h"
#include "BnToOsslMath_fp.h"
#include "EccUtil_fp.h"

#if USE_OPENSSL_FUNCTIONS_ECDSA

TPM_RC
TpmEcc_SignEcdsaOssl(
    Crypt_Int*            bnR,   // OUT: 'r' component of the signature
    Crypt_Int*            bnS,   // OUT: 's' component of the signature
    const Crypt_EccCurve* E,     // IN: the curve used in the signature
                                 //     process
    Crypt_Int*          bnD,     // IN: private signing key
    const TPM2B_DIGEST* digest,  // IN: the digest to sign
    RAND_STATE*         rand LIBTPMS_ATTR_UNUSED  // IN: used in debug of signing
)
{
    ECDSA_SIG*    sig = NULL;
    EC_KEY*       eckey;
    int           retVal;
    const BIGNUM* r;
    const BIGNUM* s;
    BIGNUM*       _d = BN_new();
    BIGNUM*       d;

    if (!_d)
        return TPM_RC_MEMORY;

    d = BigInitialized(_d, (bigConst)bnD);

    eckey = EC_KEY_new();

    if (d == NULL || eckey == NULL)
        ERROR_EXIT(TPM_RC_FAILURE);

    if (EC_KEY_set_group(eckey, E->G) != 1)
        ERROR_EXIT(TPM_RC_FAILURE);

    if (EC_KEY_set_private_key(eckey, d) != 1)
        ERROR_EXIT(TPM_RC_FAILURE);

    sig = ECDSA_do_sign(digest->b.buffer, digest->b.size, eckey);
    if (sig == NULL)
        ERROR_EXIT(TPM_RC_FAILURE);

    ECDSA_SIG_get0(sig, &r, &s);
    OsslToTpmBn((bigNum)bnR, r);
    OsslToTpmBn((bigNum)bnS, s);

    retVal = TPM_RC_SUCCESS;

 Exit:
    BN_clear_free(_d);
    EC_KEY_free(eckey);
    ECDSA_SIG_free(sig);

    return retVal;
}

TPM_RC
TpmEcc_ValidateSignatureEcdsaOssl(
    Crypt_Int*            bnR,  // IN: 'r' component of the signature
    Crypt_Int*            bnS,  // IN: 's' component of the signature
    const Crypt_EccCurve* E,    // IN: the curve used in the signature
                                //     process
    const Crypt_Point*  ecQ,    // IN: the public point of the key
    const TPM2B_DIGEST* digest  // IN: the digest that was signed
)
{
    int        retVal;
    int        rc;
    ECDSA_SIG* sig = NULL;
    EC_KEY*    eckey = NULL;
    BIGNUM*    _r = BN_new();
    BIGNUM*    _s = BN_new();
    BIGNUM*    r = NULL;
    BIGNUM*    s = NULL;
    EC_POINT*  q = EcPointInitialized((bn_point_t*)ecQ, E);

    if (!_r || !_s)
        ERROR_EXIT(TPM_RC_MEMORY);

    if (digest->b.size == CryptoCommon_HashGetDigestSize(TPM_ALG_SHA1) &&
	RuntimeProfileRequiresAttributeFlags(&g_RuntimeProfile,
					     RUNTIME_ATTRIBUTE_NO_SHA1_VERIFICATION))
	ERROR_EXIT(TPM_RC_HASH);

    r = BigInitialized(_r, (bigConst)bnR);
    s = BigInitialized(_s, (bigConst)bnS);

    sig = ECDSA_SIG_new();
    eckey = EC_KEY_new();

    if (r == NULL || s == NULL || q == NULL || sig == NULL || eckey == NULL)
        ERROR_EXIT(TPM_RC_FAILURE);

    if (EC_KEY_set_group(eckey, E->G) != 1)
        ERROR_EXIT(TPM_RC_FAILURE);

    if (EC_KEY_set_public_key(eckey, q) != 1)
        ERROR_EXIT(TPM_RC_FAILURE);

    if (ECDSA_SIG_set0(sig, r, s) != 1)
        ERROR_EXIT(TPM_RC_FAILURE);

    /* sig now owns r and s */
    _r = r = NULL;
    _s = s = NULL;

    rc = ECDSA_do_verify(digest->b.buffer, digest->b.size, sig, eckey);
    switch (rc) {
    case 1:
        retVal = TPM_RC_SUCCESS;
        break;
    case 0:
        retVal = TPM_RC_SIGNATURE;
        break;
    default:
        retVal = TPM_RC_FAILURE;
        break;
    }

 Exit:
    EC_KEY_free(eckey);
    ECDSA_SIG_free(sig);
    EC_POINT_clear_free(q);
    BN_clear_free(_r);
    BN_clear_free(_s);

    return retVal;
}

#endif
