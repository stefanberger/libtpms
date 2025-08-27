
// OpenSSL RSA functions: For some functionality it relies on the reference
//                        implementation
//
// Hooks to swap the RSA implementation at the TPM Crypt* functional interface.
//
// NOTE: CAUTION - This implementation does a direct, brute-force lift of these
// functions from the CoreLib.  It works, but this library has a bunch of internal
// dependencies on private TPM headers.  Because this hasn't been factored out as
// a clean interface there is currently a CRITICAL bit of implementation that
// any other implementation must replicate in order to work with the CoreLib.
//
// RSA_prime_flag is used to set the high-bit of the size field of a TPMT_SENSITIVE
// to indicate the format.  (See Pack and Unpack Exponent functions).
// This bit isn't reflected in the "interface" to this cryptolib and isn't documented
// in the TPM specification EITHER.  It was an implementation detail added in
// the v1.59 reference code.
//
// Any new implementation here must be careful, especially if only some functions
// are customized.
//
#ifndef _TPM_TO_RSA_REF_RSA_FUNCTIONS_H
#define _TPM_TO_RSA_REF_RSA_FUNCTIONS_H

#define TpmRsa_LibInit_IMPL()    CryptRsaInitReference()
#define TpmRsa_LibStartup_IMPL() CryptRsaStartupReference()

// Function substitutions
#define TpmRsa_Encrypt_IMPL(cOut, dIn, key, scheme, label, rand) \
    CryptRsaEncryptOssl(cOut, dIn, key, scheme, label, rand)

#define TpmRsa_Decrypt_IMPL(dOut, cIn, key, scheme, label) \
    CryptRsaDecryptOssl(dOut, cIn, key, scheme, label)

#define TpmRsa_Sign_IMPL(sigOut, key, hIn, rand) \
    CryptRsaSignOssl(sigOut, key, hIn, rand)

#define TpmRsa_ValidateSignature_IMPL(sig, key, digest) \
    CryptRsaValidateSignatureOssl(sig, key, digest)

#define TpmRsa_GenerateKey_IMPL(                                       \
    TPMT_PUBLIC_publicArea, TPMT_SENSITIVE_sensitive, Object, RAND_STATE_rand) /* libtpms added OBJECT* */ \
    CryptRsaGenerateKeyReference(                                      \
        TPMT_PUBLIC_publicArea, TPMT_SENSITIVE_sensitive, Object, RAND_STATE_rand)

#define TpmRsa_LoadPrivateExponent_IMPL(TPMT_PUBLIC_publicArea,   \
                                        TPMT_SENSITIVE_sensitive, \
                                        OBJECT_rsaKey) \
    CryptRsaLoadPrivateExponentReference(TPMT_PUBLIC_publicArea,  \
                                         TPMT_SENSITIVE_sensitive, \
                                         OBJECT_rsaKey)

#define TpmRsa_RSAEP_IMPL(dInOut, key) RSAEPReference(dInOut, key)

#define TpmRsa_RSADP_IMPL(inOut, key) RSADPReference(inOut, key)

#include "RsaOssl_fp.h"

#endif  //_TPM_TO_RSA_REF_RSA_FUNCTIONS_H
