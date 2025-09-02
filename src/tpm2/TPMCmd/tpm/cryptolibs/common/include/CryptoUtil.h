// SPDX-License-Identifier: BSD-2-Clause

// This file contains general purpose crypto utility routines.

#ifndef _CRYPTOLIBS_COMMON_CRYPTOUTIL_H_
#define _CRYPTOLIBS_COMMON_CRYPTOUTIL_H_

#include "CryptoRand_Interface.h"

//
// Library initialization
//

//*** CryptoCommon_Init()
// This function is called when the TPM receives a _TPM_Init indication.
//
// NOTE: The hash algorithms do not have to be tested, they just need to be
// available. They have to be tested before the TPM can accept HMAC authorization
// or return any result that relies on a hash algorithm.
//  Return Type: BOOL
//      TRUE(1)         initializations succeeded
//      FALSE(0)        initialization failed and caller should place the TPM into
//                      Failure Mode
BOOL CryptoCommon_Init(void);

//*** CryptoCommon_Startup()
// This function is called by TPM2_Startup() to initialize the functions in
// this cryptographic library and in the provided CryptoLibrary. This function
// and CryptUtilInit() are both provided so that the implementation may move the
// initialization around to get the best interaction.
//  Return Type: BOOL
//      TRUE(1)         startup succeeded
//      FALSE(0)        startup failed and caller should place the TPM into
//                      Failure Mode
BOOL CryptoCommon_Startup(STARTUP_TYPE type  // IN: the startup type
);

//
// Tickets
//

//*** CryptoCommon_TicketIsSafe()
// This function indicates if producing a ticket is safe.
// It checks if the leading bytes of an input buffer is TPM_GENERATED_VALUE
// or its substring of canonical form.  If so, it is not safe to produce ticket
// for an input buffer claiming to be TPM generated buffer
//  Return Type: BOOL
//      TRUE(1)         safe to produce ticket
//      FALSE(0)        not safe to produce ticket
BOOL CryptoCommon_TicketIsSafe(TPM2B* buffer);

//*** CryptoCommon_TicketComputeVerified()
// This function creates a TPMT_TK_VERIFIED ticket.
TPM_RC CryptoCommon_TicketComputeVerified(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy constant for ticket
    TPM2B_DIGEST*     digest,     // IN: digest
    TPM2B_NAME*       keyName,    // IN: name of key that signed the values
    TPMT_TK_VERIFIED* ticket      // OUT: verified ticket
);

//*** CryptoCommon_TicketComputeAuth()
// This function creates a TPMT_TK_AUTH ticket.
TPM_RC CryptoCommon_TicketComputeAuth(
    TPM_ST            type,            // IN: the type of ticket.
    TPMI_RH_HIERARCHY hierarchy,       // IN: hierarchy constant for ticket
    UINT64            timeout,         // IN: timeout
    BOOL              expiresOnReset,  // IN: flag to indicate if ticket expires on
                                       //      TPM Reset
    TPM2B_DIGEST* cpHashA,             // IN: input cpHashA
    TPM2B_NONCE*  policyRef,           // IN: input policyRef
    TPM2B_NAME*   entityName,          // IN: name of entity
    TPMT_TK_AUTH* ticket               // OUT: Created ticket
);

//*** CryptoCommon_TicketComputeHashCheck()
// This function creates a TPMT_TK_HASHCHECK ticket.
TPM_RC CryptoCommon_TicketComputeHashCheck(
    TPMI_RH_HIERARCHY  hierarchy,  // IN: hierarchy constant for ticket
    TPM_ALG_ID         hashAlg,    // IN: the hash algorithm for 'digest'
    TPM2B_DIGEST*      digest,     // IN: input digest
    TPMT_TK_HASHCHECK* ticket      // OUT: Created ticket
);

//*** CryptoCommon_TicketComputeCreation()
// This function creates a TPMT_TK_CREATION ticket.
TPM_RC CryptoCommon_TicketComputeCreation(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy for ticket
    TPM2B_NAME*       name,       // IN: object name
    TPM2B_DIGEST*     creation,   // IN: creation hash
    TPMT_TK_CREATION* ticket      // OUT: created ticket
);

//
// Object creation
//

//*** CryptoCommon_CreateObject()
// This function creates an object.
// For an asymmetric key, it will create a key pair and, for a parent key, a seed
// value for child protections.
//
// For an symmetric object, (TPM_ALG_SYMCIPHER or TPM_ALG_KEYEDHASH), it will
// create a secret key if the caller did not provide one. It will create a random
// secret seed value that is hashed with the secret value to create the public
// unique value.
//
// 'publicArea', 'sensitive', and 'sensitiveCreate' are the only required parameters
// and are the only ones that are used by TPM2_Create(). The other parameters
// are optional and are used when the generated Object needs to be deterministic.
// This is the case for both Primary Objects and Derived Objects.
//
// When a seed value is provided, a RAND_STATE will be populated and used for
// all operations in the object generation that require a random number. In the
// simplest case, TPM2_CreatePrimary() will use 'seed', 'label' and 'context' with
// context being the hash of the template. If the Primary Object is in
// the Endorsement hierarchy, it will also populate 'proof' with ehProof.
//
// For derived keys, 'seed' will be the secret value from the parent, 'label' and
// 'context' will be set according to the parameters of TPM2_CreateLoaded() and
// 'hashAlg' will be set which causes the RAND_STATE to be a KDF generator.
//
//  Return Type: TPM_RC
//      TPM_RC_KEY          a provided key is not an allowed value
//      TPM_RC_KEY_SIZE     key size in the public area does not match the size
//                          in the sensitive creation area for a symmetric key
//      TPM_RC_NO_RESULT    unable to get random values (only in derivation)
//      TPM_RC_RANGE        for an RSA key, the exponent is not supported
//      TPM_RC_SIZE         sensitive data size is larger than allowed for the
//                          scheme for a keyed hash object
//      TPM_RC_VALUE        exponent is not prime or could not find a prime using
//                          the provided parameters for an RSA key;
//                          unsupported name algorithm for an ECC key
TPM_RC
CryptoCommon_CreateObject(
    OBJECT*                object,           // IN: new object structure pointer
    TPMS_SENSITIVE_CREATE* sensitiveCreate,  // IN: sensitive creation
    RAND_STATE*            rand              // IN: the random number generator
                                             //      to use
);

//
// Object usage
//

//*** CryptoCommon_ParameterEncryption()
// This function does in-place encryption of a response parameter.
TPM_RC CryptoCommon_ParameterEncryption(
    TPM_HANDLE handle,             // IN: encrypt session handle
    TPM2B*     nonceCaller,        // IN: nonce caller
    INT32      bufferSize,         // IN: size of parameter buffer
    UINT16     leadingSizeInByte,  // IN: the size of the leading size field in
                                   //     bytes
    TPM2B_AUTH* extraKey,          // IN: additional key material other than
                                   //     sessionAuth
    BYTE* buffer                   // IN/OUT: parameter buffer to be encrypted
);

//*** CryptoCommon_ParameterDecryption()
// This function does in-place decryption of a command parameter.
//  Return Type: TPM_RC
//      TPM_RC_SIZE             The number of bytes in the input buffer is less than
//                              the number of bytes to be decrypted.
TPM_RC
CryptoCommon_ParameterDecryption(
    TPM_HANDLE handle,             // IN: encrypted session handle
    TPM2B*     nonceCaller,        // IN: nonce caller
    INT32      bufferSize,         // IN: size of parameter buffer
    UINT16     leadingSizeInByte,  // IN: the size of the leading size field in
                                   //     byte
    TPM2B_AUTH* extraKey,          // IN: the authValue
    BYTE*       buffer             // IN/OUT: parameter buffer to be decrypted
);

//*** CryptoCommon_SecretEncrypt()
// This function creates a secret value and its associated secret structure using
// an asymmetric algorithm.
//
// This function is used by TPM2_Rewrap() TPM2_MakeCredential(),
// and TPM2_Duplicate().
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES   'keyHandle' does not reference a valid decryption key
//      TPM_RC_KEY          invalid ECC key (public point is not on the curve)
//      TPM_RC_SCHEME       RSA key with an unsupported padding scheme
//      TPM_RC_VALUE        numeric value of the data to be decrypted is greater
//                          than the RSA key modulus
TPM_RC
CryptoCommon_SecretEncrypt(OBJECT*      encryptKey,  // IN: encryption key object
                           const TPM2B* label,  // IN: a null-terminated string as L
                           TPM2B_DATA*  data,   // OUT: secret value
                           TPM2B_ENCRYPTED_SECRET* secret  // OUT: secret structure
);

//*** CryptoCommon_SecretDecrypt()
// Decrypt a secret value by asymmetric (or symmetric) algorithm
// This function is used for ActivateCredential and Import for asymmetric
// decryption, and StartAuthSession for both asymmetric and symmetric
// decryption process
//
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES        RSA key is not a decryption key
//      TPM_RC_BINDING           Invalid RSA key (public and private parts are not
//                               cryptographically bound.
//      TPM_RC_ECC_POINT         ECC point in the secret is not on the curve
//      TPM_RC_INSUFFICIENT      failed to retrieve ECC point from the secret
//      TPM_RC_NO_RESULT         multiplication resulted in ECC point at infinity
//      TPM_RC_SIZE              data to decrypt is not of the same size as RSA key
//      TPM_RC_VALUE             For RSA key, numeric value of the encrypted data is
//                               greater than the modulus, or the recovered data is
//                               larger than the output buffer.
//                               For keyedHash or symmetric key, the secret is
//                               larger than the size of the digest produced by
//                               the name algorithm.
//      TPM_RC_FAILURE           internal error
TPM_RC
CryptoCommon_SecretDecrypt(
    OBJECT*      decryptKey,         // IN: decrypt key
    TPM2B_NONCE* nonceCaller,        // IN: nonceCaller.  It is needed for
                                     //     symmetric decryption.  For
                                     //     asymmetric decryption, this
                                     //     parameter is NULL
    const TPM2B*            label,   // IN: a value for L
    TPM2B_ENCRYPTED_SECRET* secret,  // IN: input secret
    TPM2B_DATA*             data     // OUT: decrypted secret value
);

//*** CryptoCommon_Sign()
// Sign a digest with asymmetric key or HMAC.
// This function is called by attestation commands and the generic TPM2_Sign
// command.
// This function checks the key scheme and digest size.  It does not
// check if the sign operation is allowed for restricted key.  It should be
// checked before the function is called.
// The function will assert if the key is not a signing key.
//
//  Return Type: TPM_RC
//      TPM_RC_SCHEME      'signScheme' is not compatible with the signing key type
//      TPM_RC_VALUE       'digest' value is greater than the modulus of
//                         'signHandle' or size of 'hashData' does not match hash
//                         algorithm in'signScheme' (for an RSA key);
//                         invalid commit status or failed to generate "r" value
//                         (for an ECC key)
TPM_RC
CryptoCommon_Sign(OBJECT*          signKey,     // IN: signing key
                  TPMT_SIG_SCHEME* signScheme,  // IN: sign scheme.
                  TPM2B_DIGEST*    digest,      // IN: The digest being signed
                  TPMT_SIGNATURE*  signature    // OUT: signature
);

//*** CryptoCommon_ValidateSignature()
// This function is used to verify a signature.  It is called by
// TPM2_VerifySignature() and TPM2_PolicySigned.
//
// Since this operation only requires use of a public key, no consistency
// checks are necessary for the key to signature type because a caller can load
// any public key that they like with any scheme that they like. This routine
// simply makes sure that the signature is correct, whatever the type.
//
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE            the signature is not genuine
//      TPM_RC_SCHEME               the scheme is not supported
//      TPM_RC_HANDLE               an HMAC key was selected but the
//                                  private part of the key is not loaded
TPM_RC
CryptoCommon_ValidateSignature(
    TPMI_DH_OBJECT  keyHandle,  // IN: The handle of sign key
    TPM2B_DIGEST*   digest,     // IN: The digest being validated
    TPMT_SIGNATURE* signature   // IN: signature
);

//
// Object validation
//

//*** CryptoCommon_ValidateKeys()
// This function is used to verify that the key material of and object is valid.
// For a 'publicOnly' object, the key is verified for size and, if it is an ECC
// key, it is verified to be on the specified curve. For a key with a sensitive
// area, the binding between the public and private parts of the key are verified.
// If the nameAlg of the key is TPM_ALG_NULL, then the size of the sensitive area
// is verified but the public portion is not verified, unless the key is an RSA key.
// For an RSA key, the reason for loading the sensitive area is to use it. The
// only way to use a private RSA key is to compute the private exponent. To compute
// the private exponent, the public modulus is used.
//  Return Type: TPM_RC
//      TPM_RC_BINDING      the public and private parts are not cryptographically
//                          bound
//      TPM_RC_HASH         cannot have a publicOnly key with nameAlg of TPM_ALG_NULL
//      TPM_RC_KEY          the public unique is not valid
//      TPM_RC_KEY_SIZE     the private area key is not valid
//      TPM_RC_TYPE         the types of the sensitive and private parts do not match
TPM_RC
CryptoCommon_ValidateKeys(TPMT_PUBLIC*    publicArea,
                          TPMT_SENSITIVE* sensitive,
                          TPM_RC          blamePublic,
                          TPM_RC          blameSensitive);

//
// Object metadata
//

//*** CryptoCommon_GetSignHashAlg()
// Get the hash algorithm of signature from a TPMT_SIGNATURE structure.
// It assumes the signature is not NULL
//  This is a function for easy access
TPMI_ALG_HASH
CryptoCommon_GetSignHashAlg(TPMT_SIGNATURE* auth  // IN: signature
);

//*** CryptoCommon_GetSignSchemeHashAlg()
// Get the hash algorithm for digesting internal statements (e.g., attestation, tickets)
// for the given signing scheme.
TPMI_ALG_HASH
CryptoCommon_GetSignSchemeHashAlg(TPMT_SIG_SCHEME* scheme  // IN: scheme
);

//*** CryptoCommon_SelectMac()
// This function is used to set the MAC scheme based on the key parameters and
// the input scheme.
//  Return Type: TPM_RC
//      TPM_RC_SCHEME       the scheme is not a valid mac scheme
//      TPM_RC_TYPE         the input key is not a type that supports a mac
//      TPM_RC_VALUE        the input scheme and the key scheme are not compatible
TPM_RC
CryptoCommon_SelectMac(TPMT_PUBLIC* publicArea, TPMI_ALG_MAC_SCHEME* inMac);

//*** CryptoCommon_SelectSignScheme()
// This function is used by the attestation and signing commands.  It implements
// the rules for selecting the signature scheme to use in signing. This function
// requires that the signing key either be TPM_RH_NULL or be loaded.
//
// If a default scheme is defined in object, the default scheme should be chosen,
// otherwise, the input scheme should be chosen.
// In the case that  both object and input scheme has a non-NULL scheme
// algorithm, if the schemes are compatible, the input scheme will be chosen.
//
// This function should not be called if 'signObject->publicArea.type' ==
// ALG_SYMCIPHER.
//
//  Return Type: BOOL
//      TRUE(1)         scheme selected
//      FALSE(0)        both 'scheme' and key's default scheme are empty; or
//                      'scheme' is empty while key's default scheme requires
//                      explicit input scheme (split signing); or
//                      non-empty default key scheme differs from 'scheme'
BOOL CryptoCommon_SelectSignScheme(OBJECT*          signObject,  // IN: signing key
                                   TPMT_SIG_SCHEME* scheme  // IN/OUT: signing scheme
);

//*** CryptoCommon_SelectSymDefObject()
// This function gets the symmetric parameters from the given object.
//
// Object types that can be restricted-decryption objects (e.g., RSA, ECC, SYMCIPHER, MLKEM)
// have symmetric parameters for child objects.
//
// This function returns FALSE for other types of objects (e.g., KEYEDHASH objects).
//
//  Return Type: BOOL
//      TRUE(1)         scheme selected
//      FALSE(0)        object is NULL, or type does not support child object symmetric parameters
BOOL CryptoCommon_SelectSymDefObject(
    OBJECT*              object,       // IN: signing key
    TPMT_SYM_DEF_OBJECT* symDefObject  // OUT: symmetric parameters
);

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
);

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
);

//
// Algorithm metadata
//

//*** CryptoCommon_IsAsymAlgorithm()
// This function indicates if an algorithm is an asymmetric algorithm.
//  Return Type: BOOL
//      TRUE(1)         if it is an asymmetric algorithm
//      FALSE(0)        if it is not an asymmetric algorithm
BOOL CryptoCommon_IsAsymAlgorithm(TPM_ALG_ID algID  // IN: algorithm ID
);

//*** CryptoCommon_IsAsymDecryptScheme()
// This function indicate if a scheme algorithm is a decrypt algorithm.
BOOL CryptoCommon_IsAsymDecryptScheme(
    TPMI_ALG_PUBLIC publicType,  // IN: Type of the object
    TPM_ALG_ID      scheme       // IN: the scheme
);

//*** CryptoCommon_IsAsymSignScheme()
// This function indicates if a scheme algorithm is a sign algorithm valid for the
// public key type.
BOOL CryptoCommon_IsAsymSignScheme(
    TPMI_ALG_PUBLIC publicType,  // IN: Type of the object
    TPM_ALG_ID      scheme       // IN: the scheme
);

//*** CryptoCommon_CompareSignSchemes()
// This function checks that the two given signing schemes are the same.
BOOL CryptoCommon_CompareSignSchemes(TPMT_SIG_SCHEME* schemeA,
                                            TPMT_SIG_SCHEME* schemeB);

//*** CryptoCommon_IsSchemeAnonymous()
// This function is used to test a scheme to see if it is an anonymous scheme
// The only anonymous scheme is ECDAA. ECDAA can be used to do things
// like U-Prove.
BOOL CryptoCommon_IsSchemeAnonymous(
    TPM_ALG_ID scheme  // IN: the scheme algorithm to test
);

//*** CryptoCommon_SymModeIsValid()
// Function checks to see if an algorithm ID is a valid, symmetric block cipher
// mode for the TPM. If 'flag' is SET, them TPM_ALG_NULL is a valid mode.
// not include the modes used for SMAC
BOOL CryptoCommon_SymModeIsValid(TPM_ALG_ID mode, BOOL flag);

//*** CryptoCommon_MacIsValidForKey()
// Check to see if the key type is compatible with the mac type
BOOL CryptoCommon_MacIsValidForKey(TPM_ALG_ID keyType, TPM_ALG_ID macAlg, BOOL flag);

//*** CryptoCommon_SmacIsValidAlg()
// This function is used to test if an algorithm is a supported SMAC algorithm. It
// needs to be updated as new algorithms are added.
BOOL CryptoCommon_SmacIsValidAlg(TPM_ALG_ID alg,
                                 BOOL FLAG  // IN: Indicates if TPM_ALG_NULL is valid
);

//*** CryptoCommon_GetCurveSignScheme()
// This function will return a pointer to the scheme of the curve.
const TPMT_ECC_SCHEME* CryptoCommon_GetCurveSignScheme(
    TPM_ECC_CURVE curveId  // IN: The curve selector
);

//*** CryptoCommon_HashGetBlockSize()
// Returns the size of the block used by the hash. If 'hashAlg' is not a hash
// algorithm, the TPM will FAIL.
//  Return Type: UINT16
//   0       TPM_ALG_NULL
//   > 0     the digest size
//
LIB_EXPORT UINT16 CryptoCommon_HashGetBlockSize(
    TPM_ALG_ID hashAlg  // IN: hash algorithm to look up
);

//*** CryptoCommon_HashGetDigestSize()
// Returns the size of the digest produced by the hash. If 'hashAlg' is not a hash
// algorithm, the TPM will FAIL.
//  Return Type: UINT16
//   0       TPM_ALG_NULL
//   > 0     the digest size
//
LIB_EXPORT UINT16 CryptoCommon_HashGetDigestSize(
    TPM_ALG_ID hashAlg  // IN: hash algorithm to look up
);

//*** CryptoCommon_HashBlock()
// Start a hash, hash a single block, update 'digest' and return the size of
// the results.
//
// The 'digestSize' parameter can be smaller than the digest. If so, only the more
// significant bytes are returned.
//  Return Type: UINT16
//  >= 0        number of bytes placed in 'dOut'
LIB_EXPORT UINT16 CryptoCommon_HashBlock(
    TPM_ALG_ID  hashAlg,   // IN: The hash algorithm
    UINT32      dataSize,  // IN: size of buffer to hash
    const BYTE* data,      // IN: the buffer to hash
    UINT32      dOutSize,  // IN: size of the digest buffer
    BYTE*       dOut       // OUT: digest buffer
);

//
// OID helpers for x509
//

//*** CryptoCommon_HashGetOid()
// This function returns a pointer to DER=encoded OID for a hash algorithm. All OIDs
// are full OID values including the Tag (0x06) and length byte.
LIB_EXPORT const BYTE* CryptoCommon_HashGetOid(TPM_ALG_ID hashAlg);

//
// Hashing convenience functions for various types
//

//*** CryptoCommon_DigestUpdate2B()
// This function updates a digest (hash or HMAC) with a TPM2B.
//
// This function can be used for both HMAC and hash functions so the
// 'digestState' is void so that either state type can be passed.
LIB_EXPORT void CryptoCommon_DigestUpdate2B(
    PHASH_STATE  state,  // IN: the digest state
    const TPM2B* bIn     // IN: 2B containing the data
);

//*** CryptoCommon_DigestUpdateInt()
// This function is used to include an integer value to a hash stack. The function
// marshals the integer into its canonical form before calling CryptDigestUpdate().
LIB_EXPORT void CryptoCommon_DigestUpdateInt(
    void*  state,    // IN: the state of hash stack
    UINT32 intSize,  // IN: the size of 'intValue' in bytes
    UINT64 intValue  // IN: integer value to be hashed
);

//*** CryptoCommon_HmacStart2B()
// This function starts an HMAC and returns the size of the digest
// that will be produced.
//
// This function is provided to support the most common use of starting an HMAC
// with a TPM2B key.
//
// The caller must provide a block of memory in which the hash sequence state
// is kept.  The caller should not alter the contents of this buffer until the
// hash sequence is completed or abandoned.
//
//  Return Type: UINT16
//      > 0     the digest size of the algorithm
//      = 0     the hashAlg was TPM_ALG_NULL
LIB_EXPORT UINT16 CryptoCommon_HmacStart2B(
    PHMAC_STATE hmacState,  // OUT: the state of HMAC stack. It will be used
    //     in HMAC update and completion
    TPMI_ALG_HASH hashAlg,  // IN: hash algorithm
    P2B           key       // IN: HMAC key
);

//*** CryptoCommon_HmacEnd2B()
//   This function is the same as CryptHmacEnd() but the HMAC result
//   is returned in a TPM2B which is the most common use.
//  Return Type: UINT16
//      >=0     the number of bytes placed in 'digest'
LIB_EXPORT UINT16 CryptoCommon_HmacEnd2B(
    PHMAC_STATE hmacState,  // IN: the state of HMAC stack
    P2B         digest      // OUT: HMAC
);

//*** CryptoCommon_HashEnd2B()
// This function is the same as CryptCompleteHash() but the digest is
// placed in a TPM2B. This is the most common use and this is provided
// for specification clarity. 'digest.size' should be set to indicate the number of
// bytes to place in the buffer
//  Return Type: UINT16
//      >=0     the number of bytes placed in 'digest.buffer'
LIB_EXPORT UINT16 CryptoCommon_HashEnd2B(
    PHASH_STATE state,  // IN: the hash state
    P2B         digest  // IN: the size of the buffer Out: requested
                        //     number of bytes
);

//
// Byte array helpers
//

//*** UnsignedCmpB
// This function compare two unsigned values. The values are byte-aligned,
// big-endian numbers (e.g, a hash).
//  Return Type: int
//      1          if (a > b)
//      0          if (a = b)
//      -1         if (a < b)
LIB_EXPORT int CryptoCommon_UnsignedCompareB(UINT32      aSize,  // IN: size of a
                                             const BYTE* a,      // IN: a
                                             UINT32      bSize,  // IN: size of b
                                             const BYTE* b       // IN: b
);

//***CryptoCommon_SignedCompareB()
// Compare two signed integers:
//  Return Type: int
//      1         if a > b
//      0         if a = b
//      -1        if a < b
int CryptoCommon_SignedCompareB(const UINT32 aSize,  // IN: size of a
                                const BYTE*  a,      // IN: a buffer
                                const UINT32 bSize,  // IN: size of b
                                const BYTE*  b       // IN: b buffer
);

//*** CryptoCommon_ShiftLeft()
// This function shifts a byte buffer (a TPM2B) one byte to the left. That is,
// the most significant bit of the most significant byte is lost.
TPM2B* CryptoCommon_ShiftLeft(
    TPM2B* value  // IN/OUT: value to shift and shifted value out
);

//*** CryptoCommon_AdjustNumberB()
// Remove/add leading zeros from a number in a TPM2B. Will try to make the number
// by adding or removing leading zeros. If the number is larger than the requested
// size, it will make the number as small as possible. Setting 'requestedSize' to
// zero is equivalent to requesting that the number be normalized.
UINT16
CryptoCommon_AdjustNumberB(TPM2B* num, UINT16 requestedSize);

#endif  // __CRYPTOLIBS_COMMON_CRYPTOUTIL_H_
