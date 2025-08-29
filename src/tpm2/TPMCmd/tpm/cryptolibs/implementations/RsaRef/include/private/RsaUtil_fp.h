// SPDX-License-Identifier: BSD-2-Clause

#ifndef _CRYPTOLIBS_RSAREF_RSAUTIL_FP_H_
#define _CRYPTOLIBS_RSAREF_RSAUTIL_FP_H_

#include <tpm_public/tpm_public.h>
#include <tpm_public/TpmAlgorithmDefines.h>
#include <tpm_public/GpMacros.h>  // requires TpmFail_fp.h
#include <tpm_public/Capabilities.h>
#include <tpm_public/TpmTypes.h>  // requires capabilities & GpMacros
#include <CryptoRand_Interface.h>
#include <CryptoMath_Interface.h>

// Caches the given privateExponent structure in the RSA cache
// unless the public exponent is non-standard.
// Returns TRUE if cache is updated.
// Returns FALSE in 3 cases:
// 1. non-default public exponent
// 2. cache compiler option not enabled
// 3. internal error (triggers failure mode in this case)
BOOL TpmRsaUtil_StorePrivateExponentInCache(Crypt_Int* E,  // IN: the public exponent
                                            Crypt_Int* N,  // IN: the public modulus
                                            privateExponent* Z  // IN:
);

// Searches the LRU key cache to see if the given RSA key has already calculated
// a private exponent structure.
// Returns: TRUE if found. FALSE can indicate a miss, or an internal error leading to FAILURE mode.
BOOL TpmRsaUtil_LoadPrivateExponentFromCache(Crypt_Int* E,  // IN: the public exponent
                                             Crypt_Int* N,  // IN: the public modulus
                                             privateExponent* Z  // OUT:
);

// Initializes the private exponent.
// Returns: Pointer to the initialized private exponent
privateExponent* TpmRsaUtil_InitializeExponent(privateExponent* Z);

// Swaps the pointers for P and Q if Q is larger than P.
void TpmRsaUtil_MakePgreaterThanQ(privateExponent* Z);

// Packs the private exponent into a TPM2B_PRIVATE_KEY_RSA structure.
// Returns: TRUE if packing is successful, FALSE otherwise
BOOL TpmRsaUtil_PackExponent(TPM2B_PRIVATE_KEY_RSA* packed, privateExponent* Z);

// Unpacks the private exponent from a TPM2B_PRIVATE_KEY_RSA structure.
// Returns: TRUE if unpacking is successful, FALSE otherwise
BOOL TpmRsaUtil_UnpackExponent(TPM2B_PRIVATE_KEY_RSA* b, privateExponent* Z);

// Computes the private exponent using the public exponent.
// Returns: TRUE if computation is successful, FALSE otherwise
BOOL TpmRsaUtil_ComputePrivateExponent(
    Crypt_Int* pubExp, Crypt_Int* pubMod, privateExponent* Z);

// Performs a private key operation on the input number using the private exponent.
// Returns: TRUE if the operation is successful, FALSE otherwise
BOOL TpmRsaUtil_PrivateKeyOp(Crypt_Int* inOut,   // IN/OUT: number to be exponentiated
                             Crypt_Int* N,       // IN: public modulus
                             privateExponent* Z  // IN: private exponent
);

#endif  // _CRYPTOLIBS_RSAREF_RSAUTIL_FP_H_
