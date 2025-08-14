
// Copyright (c) Microsoft Corporation.  All rights reserved.
// This is the interface expected of the RSA Crypto Library.
// The RSA functions are called through these inline functions
// and call the respective IMPL functions that are defined
// by the actual RSA CryptoLib being used

#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>
#include "TpmToRsaRefRsaFunctions.h"

#if ALG_RSA
// Underlying declarations that all implementations must support

//*** TpmRsa_LibInit()
// Function called at _TPM_Init().
BOOL TpmRsa_LibInit(void)
{
    return TpmRsa_LibInit_IMPL();
}

//*** TpmRsa_LibStartup()
// Function called at TPM2_Startup()
BOOL TpmRsa_LibStartup(void)
{
    return TpmRsa_LibStartup_IMPL();
}

//*** TpmRsa_Encrypt()
// This is the entry point for encryption using RSA. Encryption is
// use of the public exponent. The padding parameter determines what
// padding will be used.
//
// The 'cOutSize' parameter must be at least as large as the size of the key.
//
// If the padding is RSA_PAD_NONE, 'dIn' is treated as a number. It must be
// lower in value than the key modulus.
// NOTE: If dIn has fewer bytes than cOut, then we don't add low-order zeros to
//       dIn to make it the size of the RSA key for the call to RSAEP. This is
//       because the high order bytes of dIn might have a numeric value that is
//       greater than the value of the key modulus. If this had low-order zeros
//       added, it would have a numeric value larger than the modulus even though
//       it started out with a lower numeric value.
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE     'cOutSize' is too small (must be the size
//                        of the modulus)
//      TPM_RC_SCHEME    'padType' is not a supported scheme
//
LIB_EXPORT TPM_RC TpmRsa_Encrypt(
    TPM2B_PUBLIC_KEY_RSA* cOut,    // OUT: the encrypted data
    TPM2B*                dIn,     // IN: the data to encrypt
    OBJECT*               key,     // IN: the key used for encryption
    TPMT_RSA_DECRYPT*     scheme,  // IN: the type of padding and hash
                                   //     if needed
    const TPM2B* label,            // IN: in case it is needed
    RAND_STATE*  rand              // IN: random number generator
                                   //     state (mostly for testing)
)
{
    return TpmRsa_Encrypt_IMPL(cOut, dIn, key, scheme, label, rand);
}

//*** TpmRsa_Decrypt()
// This is the entry point for decryption using RSA. Decryption is
// use of the private exponent. The 'padType' parameter determines what
// padding was used.
//
//  Return Type: TPM_RC
//      TPM_RC_SIZE        'cInSize' is not the same as the size of the public
//                          modulus of 'key'; or numeric value of the encrypted
//                          data is greater than the modulus
//      TPM_RC_VALUE       'dOutSize' is not large enough for the result
//      TPM_RC_SCHEME      'padType' is not supported
//
LIB_EXPORT TPM_RC TpmRsa_Decrypt(
    TPM2B*            dOut,    // OUT: the decrypted data
    TPM2B*            cIn,     // IN: the data to decrypt
    OBJECT*           key,     // IN: the key to use for decryption
    TPMT_RSA_DECRYPT* scheme,  // IN: the padding scheme
    const TPM2B*      label    // IN: in case it is needed for the scheme
)
{
    return TpmRsa_Decrypt_IMPL(dOut, cIn, key, scheme, label);
}

//*** TpmRsa_Sign()
// This function is used to generate an RSA signature of the type indicated in
// 'scheme'.
//
//  Return Type: TPM_RC
//      TPM_RC_SCHEME       'scheme' or 'hashAlg' are not supported
//      TPM_RC_VALUE        'hInSize' does not match 'hashAlg' (for RSASSA)
//
LIB_EXPORT TPM_RC TpmRsa_Sign(TPMT_SIGNATURE* sigOut,
                              OBJECT*         key,  // IN: key to use
                              TPM2B_DIGEST*   hIn,  // IN: the digest to sign
                              RAND_STATE*     rand  // IN: the random number generator
                              //      to use (mostly for testing)
)
{
    return TpmRsa_Sign_IMPL(sigOut, key, hIn, rand);
}

//*** TpmRsa_ValidateSignature()
// This function is used to validate an RSA signature. If the signature is valid
// TPM_RC_SUCCESS is returned. If the signature is not valid, TPM_RC_SIGNATURE is
// returned. Other return codes indicate either parameter problems or fatal errors.
//
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE    the signature does not check
//      TPM_RC_SCHEME       unsupported scheme or hash algorithm
//
LIB_EXPORT TPM_RC TpmRsa_ValidateSignature(
    TPMT_SIGNATURE* sig,    // IN: signature
    OBJECT*         key,    // IN: public modulus
    TPM2B_DIGEST*   digest  // IN: The digest being validated
)
{
    return TpmRsa_ValidateSignature_IMPL(sig, key, digest);
}

//*** TpmRsa_GenerateKey()
// Generate an RSA key from a provided seed
//  Return Type: TPM_RC
//      TPM_RC_CANCELED     operation was canceled
//      TPM_RC_RANGE        public exponent is not supported
//      TPM_RC_VALUE        could not find a prime using the provided parameters
LIB_EXPORT TPM_RC TpmRsa_GenerateKey(
    TPMT_PUBLIC*    publicArea,
    TPMT_SENSITIVE* sensitive,
    OBJECT*         rsaKey,
    RAND_STATE*     rand  // IN: if not NULL, the deterministic
                          //     RNG state
)
{
    return TpmRsa_GenerateKey_IMPL(publicArea, sensitive, rsaKey, rand);
}

//*** TpmRsa_LoadPrivateExponent()
// This function is called to generate the private exponent of an RSA key.
//  Return Type: TPM_RC
//      TPM_RC_BINDING      public and private parts of 'rsaKey' are not matched
TPM_RC
TpmRsa_LoadPrivateExponent(TPMT_PUBLIC* publicArea, TPMT_SENSITIVE* sensitive,
                           OBJECT *rsaKey) /* libtpms added OBJECT* */
{
    return TpmRsa_LoadPrivateExponent_IMPL(publicArea, sensitive, rsaKey);
}

#if !USE_OPENSSL_FUNCTIONS_RSA	// libtpms added
//*** TpmRsa_RSAEP()
// This function performs the RSAEP operation defined in PKCS#1v2.1. It is
// an exponentiation of a value ('m') with the public exponent ('e'), modulo
// the public ('n').
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE     number to exponentiate is larger than the modulus
//
TPM_RC TpmRsa_RSAEP(TPM2B* dInOut,  // IN: size of the encrypted block and the size of
                                    //     the encrypted value. It must be the size of
                                    //     the modulus.
                                    // OUT: the encrypted data. Will receive the
                                    //      decrypted value
                    OBJECT* key     // IN: the key to use
)
{
    return TpmRsa_RSAEP_IMPL(dInOut, key);
}

//*** TpmRsa_RSADP
// This function performs the RSADP operation defined in PKCS#1v2.1. It is
// an exponentiation of a value ('c') with the private exponent ('d'), modulo
// the public modulus ('n'). The decryption is in place.
//
// This function also checks the size of the private key. If the size indicates
// that only a prime value is present, the key is converted to being a private
// exponent.
//
//  Return Type: TPM_RC
//      TPM_RC_SIZE         the value to decrypt is larger than the modulus
//
TPM_RC TpmRsa_RSADP(TPM2B*  inOut,  // IN/OUT: the value to encrypt
                    OBJECT* key     // IN: the key
)
{
    return TpmRsa_RSADP_IMPL(inOut, key);
}
#endif /* !USE_OPENSSL_FUNCTIONS_RSA */	// libtpms added

#endif  // ALG_RSA
