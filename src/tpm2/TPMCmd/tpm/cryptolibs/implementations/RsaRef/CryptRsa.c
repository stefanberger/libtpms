// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
//
// This file contains implementation of cryptographic primitives for RSA.
// Vendors may replace the implementation in this file with their own library
// functions.

//**  Includes

#include "CryptoRsa_Interface.h"
#include "CryptRsaLib.h"
#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

#include <assert.h>	// libtpms added
#if USE_OPENSSL_FUNCTIONS_RSA
#  include "Helpers_fp.h"
#endif

#if ALG_RSA

//**  Obligatory Initialization Functions

//*** CryptoRsa_LibInit()
// Function called at _TPM_Init().
LIB_EXPORT BOOL CryptoRsa_LibInit(void)
{
    return TRUE;
}

//*** CryptoRsa_LibStartup()
// Function called at TPM2_Startup().
LIB_EXPORT BOOL CryptoRsa_LibStartup(void)
{
    return TRUE;
}

#  if SIMULATION
//*** CryptoRsa_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoRsa_LibSimulationEnd(void)
{
    CryptoMath_LibSimulationEnd();
}
#  endif  // SIMULATION

#if !USE_OPENSSL_FUNCTIONS_RSA         // libtpms added

//*** RSAEP()
// This function performs the RSAEP operation defined in PKCS#1v2.1. It is
// an exponentiation of a value ('m') with the public exponent ('e'), modulo
// the public ('n').
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE     number to exponentiate is larger than the modulus
//
static					// libtpms added
TPM_RC RSAEP(TPM2B* dInOut,  // IN: size of the encrypted block and the size of
                             //     the encrypted value. It must be the size of
                             //     the modulus.
                             // OUT: the encrypted data. Will receive the
                             //      decrypted value
             OBJECT* key     // IN: the key to use
)
{
    TPM2B_TYPE(4BYTES, 4);
    TPM2B_4BYTES e2B;
    UINT32       e = key->publicArea.parameters.rsaDetail.exponent;
    //
    if(e == 0)
        e = RSA_DEFAULT_PUBLIC_EXPONENT;
    UINT32_TO_BYTE_ARRAY(e, e2B.t.buffer);
    e2B.t.size = 4;
    return CryptoMath_ModExpB(dInOut->size,
                              dInOut->buffer,
                              dInOut->size,
                              dInOut->buffer,
                              e2B.t.size,
                              e2B.t.buffer,
                              key->publicArea.unique.rsa.t.size,
                              key->publicArea.unique.rsa.t.buffer);
}

//*** RSADP()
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
static					// libtpms added
TPM_RC RSADP(TPM2B*  inOut,  // IN/OUT: the value to encrypt
             OBJECT* key     // IN: the key
)
{
    CRYPT_RSA_INITIALIZED(bnM, inOut);
    CRYPT_RSA_INITIALIZED(bnN, &key->publicArea.unique.rsa);
    NEW_PRIVATE_EXPONENT(Z);

    if(CryptoCommon_UnsignedCompareB(inOut->size,
                                     inOut->buffer,
                                     key->publicArea.unique.rsa.t.size,
                                     key->publicArea.unique.rsa.t.buffer)
       >= 0)
    {
        return TPM_RC_SIZE;
    }

    // Private key operation requires that private exponent be loaded.
    // During self-test, this might not be the case so load it up if it hasn't
    // already been done
    if(!key->attributes.privateExp)					// libtpms changed begin: use older verions
    {
        if(CryptoRsa_LoadPrivateExponent(&key->publicArea, &key->sensitive, key)
           != TPM_RC_SUCCESS)
            return TPM_RC_BINDING;
    }
    GOTO_ERROR_UNLESS(CryptoMath_IntFrom2B(Z->P, &key->sensitive.sensitive.rsa.b) != NULL);
    RsaSetExponentFromOld(Z, &key->privateExponent);
    // GOTO_ERROR_UNLESS(UnpackExponent(&key->sensitive.sensitive.rsa, Z));	// libtpms changed end
    GOTO_ERROR_UNLESS(TpmRsaUtil_PrivateKeyOp(bnM, bnN, Z));
    GOTO_ERROR_UNLESS(CryptoMath_IntTo2B(bnM, inOut, inOut->size));
    return TPM_RC_SUCCESS;
Error:
    return TPM_RC_FAILURE;
}
#endif				// libtpms added

//** Externally Accessible Functions

//*** CryptoRsa_LoadPrivateExponent()
// This function is called to generate the private exponent of an RSA key.
//  Return Type: TPM_RC
//      TPM_RC_BINDING      public and private parts of 'rsaKey' are not matched
TPM_RC
CryptoRsa_LoadPrivateExponent(TPMT_PUBLIC*    publicArea,
                              TPMT_SENSITIVE* sensitive,
                              OBJECT*         rsaKey	// libtpms added: Should only be NULL
                              // in case this function is called for parameter 'testing', such as by
                              // TPM2_Import() -> ObjectLoad().
)
{
    TPM_RC   retVal   = TPM_RC_SUCCESS;
    //uint16_t sizeFlag = RSA_prime_flag;

    //
    if(!rsaKey || !rsaKey->attributes.privateExp)			// libtpms changed: still keep rsaKey for privateExp flag
    {
        // if sensitive area is size of a single prime (half modulus), then it is
        // just P, so compute the rest of the data.
        if((sensitive->sensitive.rsa.t.size * 2) == publicArea->unique.rsa.t.size)
        {
            NEW_PRIVATE_EXPONENT(Z);
            CRYPT_RSA_INITIALIZED(bnN, &publicArea->unique.rsa);
            CRYPT_RSA_VAR(bnQr);
            CRYPT_INT_VAR(bnE, RADIX_BITS);

            TPM_DO_SELF_TEST(TPM_ALG_NULL);

            if(sensitive->sensitive.rsa.t.size * 2 != publicArea->unique.rsa.t.size)
            {
                ERROR_EXIT(TPM_RC_BINDING);
            }

            // Initialize the exponent
            CryptoMath_SetWord(bnE, publicArea->parameters.rsaDetail.exponent);
            if(CryptoMath_IsZero(bnE))
            {
                CryptoMath_SetWord(bnE, RSA_DEFAULT_PUBLIC_EXPONENT);
            }

            // Convert first prime to 2B
            if(CryptoMath_IntFrom2B(Z->P, &sensitive->sensitive.rsa.b) == NULL)
            {
                ERROR_EXIT(TPM_RC_BINDING);
            }

            // Make sure that the prime is not plain wrong
            if(CryptoMath_IsZero(Z->P))
            {
                ERROR_EXIT(TPM_RC_BINDING);
            }

            // Check our LRU cache for this key's values.  If found, just load them from there.
            // else, continue and calculate them.
            if(0 && TpmRsaUtil_LoadPrivateExponentFromCache(bnE, bnN, Z))
            {
                retVal = TPM_RC_SUCCESS;
            }
            else
            {
                // Did cache search trigger failure mode? If so, percolate up
                if(_plat__InFailureMode())
                {
                    ERROR_EXIT(TPM_RC_FAILURE);
                }

                // Find the second prime by division. This uses 'bQ' rather than Z->Q
                // because the division could make the quotient larger than a prime during
                // some intermediate step.
                if(!CryptoMath_Divide(Z->Q, bnQr, bnN, Z->P))
                {
                    ERROR_EXIT(TPM_RC_BINDING);
                }
                if(!CryptoMath_IsZero(bnQr))
                {
                    // Non-Zero Q remainder - binding error
                    ERROR_EXIT(TPM_RC_BINDING);
                }

                // Compute the private exponent and return it if found
                if (rsaKey) {						// libtpms added begin
                    RsaInitializeExponentOld(&rsaKey->privateExponent);
                    CryptoMath_Copy((Crypt_Int *)&rsaKey->privateExponent.Q, Z->Q);	// preserve Q
                }							// libtpms added end
                if(!TpmRsaUtil_ComputePrivateExponent(bnE, bnN, Z))
                {
                    // Unable to compute private exponent, something is wrong, like
                    // a bad modulus.
                    ERROR_EXIT(TPM_RC_BINDING);
                }
                // GOTO_ERROR_UNLESS(PackExponent(&sensitive->sensitive.rsa, Z)); // libtpms: never pack/unpack

#if 0						// libtpms added: never pack
                // Update the sensitive area to the packed format
                // if we got this far and can't pack it, then it's failure mode.
                VERIFY_CRYPTO_OR_EXIT_RC(
                    TpmRsaUtil_PackExponent(&sensitive->sensitive.rsa, Z));
#endif						// libtpms added
                if (rsaKey)	{					// libtpms added begin
                    RsaSetExponentOld(&rsaKey->privateExponent, Z);	// preserve dP, dQ, qInv
                }							// libtpms added end
            }
        }
        else
            assert(FALSE);						// libtpms changed begin
        if (rsaKey)
            rsaKey->attributes.privateExp = TRUE;
    }
Exit:
    return retVal;
}

#if !USE_OPENSSL_FUNCTIONS_RSA		// libtpms added
//*** CryptRsaEncrypt()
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
LIB_EXPORT TPM_RC CryptoRsa_Encrypt(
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
    TPM_RC               retVal = TPM_RC_SUCCESS;
    TPM2B_PUBLIC_KEY_RSA dataIn;
    //
    // if the input and output buffers are the same, copy the input to a scratch
    // buffer so that things don't get messed up.
    if(dIn == &cOut->b)
    {
        MemoryCopy2B(&dataIn.b, dIn, sizeof(dataIn.t.buffer));
        dIn = &dataIn.b;
    }
    // All encryption schemes return the same size of data
    cOut->t.size = key->publicArea.unique.rsa.t.size;
    TPM_DO_SELF_TEST(scheme->scheme);

    switch(scheme->scheme)
    {
        case TPM_ALG_NULL:  // 'raw' encryption
        {
            INT32 i;
            INT32 dSize = dIn->size;
            // dIn can have more bytes than cOut as long as the extra bytes
            // are zero. Note: the more significant bytes of a number in a byte
            // buffer are the bytes at the start of the array.
            if (RuntimeProfileRequiresAttributeFlags(&g_RuntimeProfile,	// libtpms added begin
                                                     RUNTIME_ATTRIBUTE_NO_UNPADDED_ENCRYPTION))
                ERROR_EXIT(TPM_RC_SCHEME);				// libtpms added end
            for(i = 0; (i < dSize) && (dIn->buffer[i] == 0); i++)
                ;
            dSize -= i;
            if(dSize > cOut->t.size)
                ERROR_EXIT(TPM_RC_VALUE);
            // Pad cOut with zeros if dIn is smaller
            memset(cOut->t.buffer, 0, cOut->t.size - dSize);
            // And copy the rest of the value
            MemoryCopy(&cOut->t.buffer[cOut->t.size - dSize], &dIn->buffer[i], dSize);

            // If the size of dIn is the same as cOut dIn could be larger than
            // the modulus. If it is, then RSAEP() will catch it.
        }
        break;
        case TPM_ALG_RSAES:
            retVal = TpmRsa_RSAES_PKCS1v1_5Encode(&cOut->b, dIn, rand);
            break;
        case TPM_ALG_OAEP:
            retVal = TpmRsa_OaepEncode(
                &cOut->b, scheme->details.oaep.hashAlg, label, dIn, rand);
            break;
        default:
            ERROR_EXIT(TPM_RC_SCHEME);
            break;
    }
    // All the schemes that do padding will come here for the encryption step
    // Check that the Encoding worked
    if(retVal == TPM_RC_SUCCESS)
        // Padding OK so do the encryption
        retVal = RSAEP(&cOut->b, key);
Exit:
    return retVal;
}

//*** CryptoRsa_Decrypt()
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
LIB_EXPORT TPM_RC CryptoRsa_Decrypt(
    TPM2B*            dOut,    // OUT: the decrypted data
    TPM2B*            cIn,     // IN: the data to decrypt
    OBJECT*           key,     // IN: the key to use for decryption
    TPMT_RSA_DECRYPT* scheme,  // IN: the padding scheme
    const TPM2B*      label    // IN: in case it is needed for the scheme
)
{
    TPM_RC retVal;

    // Make sure that the necessary parameters are provided
    pAssert_RC(cIn != NULL && dOut != NULL && key != NULL);

    // Size is checked to make sure that the encrypted value is the right size
    if(cIn->size != key->publicArea.unique.rsa.t.size)
        ERROR_EXIT(TPM_RC_SIZE);

    TPM_DO_SELF_TEST(scheme->scheme);

    // For others that do padding, do the decryption in place and then
    // go handle the decoding.
    retVal = RSADP(cIn, key);
    if(retVal == TPM_RC_SUCCESS)
    {
        // Remove padding
        switch(scheme->scheme)
        {
            case TPM_ALG_NULL:
                if (RuntimeProfileRequiresAttributeFlags(&g_RuntimeProfile,	// libtpms added begin
                                                         RUNTIME_ATTRIBUTE_NO_UNPADDED_ENCRYPTION))
                    return TPM_RC_SCHEME;					// libtpms added end
                if(dOut->size < cIn->size)
                    return TPM_RC_VALUE;
                MemoryCopy2B(dOut, cIn, dOut->size);
                break;
            case TPM_ALG_RSAES:
                retVal = TpmRsa_RSAES_Decode(dOut, cIn);
                break;
            case TPM_ALG_OAEP:
                retVal =
                    TpmRsa_OaepDecode(dOut, scheme->details.oaep.hashAlg, label, cIn);
                break;
            default:
                retVal = TPM_RC_SCHEME;
                break;
        }
    }
Exit:
    return retVal;
}

//*** CryptoRsa_Sign()
// This function is used to generate an RSA signature of the type indicated in
// 'scheme'.
//
//  Return Type: TPM_RC
//      TPM_RC_SCHEME       'scheme' or 'hashAlg' are not supported
//      TPM_RC_VALUE        'hInSize' does not match 'hashAlg' (for RSASSA)
//
LIB_EXPORT TPM_RC CryptoRsa_Sign(TPMT_SIGNATURE* sigOut,
                                 OBJECT*         key,  // IN: key to use
                                 TPM2B_DIGEST*   hIn,  // IN: the digest to sign
                                 RAND_STATE* rand  // IN: the random number generator
                                                   //      to use (mostly for testing)
)
{
    TPM_RC retVal = TPM_RC_SUCCESS;
    UINT16 modSize;

    // parameter checks
    pAssert_RC(sigOut != NULL && key != NULL && hIn != NULL);

    modSize = key->publicArea.unique.rsa.t.size;

    // for all non-null signatures, the size is the size of the key modulus
    sigOut->signature.rsapss.sig.t.size = modSize;

    TPM_DO_SELF_TEST(sigOut->sigAlg);

    switch(sigOut->sigAlg)
    {
        case TPM_ALG_NULL:
            sigOut->signature.rsapss.sig.t.size = 0;
            return TPM_RC_SUCCESS;
        case TPM_ALG_RSAPSS:
            retVal = TpmRsa_PssEncode(&sigOut->signature.rsapss.sig.b,
                                      sigOut->signature.rsapss.hash,
                                      &hIn->b,
                                      rand);
            break;
        case TPM_ALG_RSASSA:
            retVal = TpmRsa_RSASSA_Encode(&sigOut->signature.rsassa.sig.b,
                                          sigOut->signature.rsassa.hash,
                                          &hIn->b);
            break;
        default:
            retVal = TPM_RC_SCHEME;
    }
    if(retVal == TPM_RC_SUCCESS)
    {
        // Do the encryption using the private key
        retVal = RSADP(&sigOut->signature.rsapss.sig.b, key);
    }
    return retVal;
}

//*** CryptoRsa_ValidateSignature()
// This function is used to validate an RSA signature. If the signature is valid
// TPM_RC_SUCCESS is returned. If the signature is not valid, TPM_RC_SIGNATURE is
// returned. Other return codes indicate either parameter problems or fatal errors.
//
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE    the signature does not check
//      TPM_RC_SCHEME       unsupported scheme or hash algorithm
//
LIB_EXPORT TPM_RC CryptoRsa_ValidateSignature(
    TPMT_SIGNATURE* sig,    // IN: signature
    OBJECT*         key,    // IN: public modulus
    TPM2B_DIGEST*   digest  // IN: The digest being validated
)
{
    TPM_RC retVal;
    //
    // Fatal programming errors
    pAssert_RC(key != NULL && sig != NULL && digest != NULL);
    switch(sig->sigAlg)
    {
        case TPM_ALG_RSAPSS:
        case TPM_ALG_RSASSA:
            break;
        default:
            return TPM_RC_SCHEME;
    }

    // Errors that might be caused by calling parameters
    if(sig->signature.rsassa.sig.t.size != key->publicArea.unique.rsa.t.size)
        ERROR_EXIT(TPM_RC_SIGNATURE);

    TPM_DO_SELF_TEST(sig->sigAlg);

    // Decrypt the block
    retVal = RSAEP(&sig->signature.rsassa.sig.b, key);
    if(retVal == TPM_RC_SUCCESS)
    {
        switch(sig->sigAlg)
        {
            case TPM_ALG_RSAPSS:
                retVal = TpmRsa_PssDecode(sig->signature.any.hashAlg,
                                          &digest->b,
                                          &sig->signature.rsassa.sig.b);
                break;
            case TPM_ALG_RSASSA:
                retVal = TpmRsa_RSASSA_Decode(sig->signature.any.hashAlg,
                                              &digest->b,
                                              &sig->signature.rsassa.sig.b);
                break;
            default:
                return TPM_RC_SCHEME;
        }
    }
Exit:
    return (retVal != TPM_RC_SUCCESS) ? TPM_RC_SIGNATURE : TPM_RC_SUCCESS;
}
#endif					// libtpms added

#  if SIMULATION && USE_RSA_KEY_CACHE
extern int s_rsaKeyCacheEnabled;
int        GetCachedRsaKey(
           TPMT_PUBLIC* publicArea, TPMT_SENSITIVE* sensitive, RAND_STATE* rand);
#    define GET_CACHED_KEY(publicArea, sensitive, rand) \
        (s_rsaKeyCacheEnabled && GetCachedRsaKey(publicArea, sensitive, rand))
#  else
#    define GET_CACHED_KEY(key, rand)
#  endif

static TPM_RC								// libtpms added begin
CryptRSAPairwiseConsistencyTest(OBJECT *key)
{
    TPM2B_PUBLIC_KEY_RSA enc = {
        .t.size = 0,
    };
    TPM2B_PUBLIC_KEY_RSA out = {
        .t.size = sizeof(out.t.buffer),
    };
    TPM2B_TYPE(PLAIN, 20);
    TPM2B_PLAIN          plain = {
        .t.size = sizeof(plain.t.buffer),
    };
    TPM2B_LABEL          label = {{5, {"label"}}};
    TPMT_RSA_DECRYPT     scheme = {
	.scheme               = TPM_ALG_OAEP,
	.details.oaep.hashAlg = TPM_ALG_SHA256,
    };
    TPMT_SIGNATURE       sigOut = {
	.sigAlg                = TPM_ALG_RSAPSS,
	.signature.rsapss.hash = TPM_ALG_SHA256,
    };
    TPM2B_DIGEST         digest = {
        .t.size = SHA256_DIGEST_SIZE,
    };
    TPM_RC               retVal;

    /* encrypt + decrypt */
    CryptoRand_DRBG_Generate(NULL, plain.t.buffer, plain.t.size);
    retVal = CryptoRsa_Encrypt(&enc, &plain.b, key, &scheme, &label.b, NULL);
    if (retVal)
	return retVal;
    if (enc.b.size == plain.b.size ||
        enc.b.size != key->publicArea.unique.rsa.t.size)
        return TPM_RC_FAILURE;

    retVal = CryptoRsa_Decrypt(&out.b, &enc.b, key, &scheme, &label.b);
    if (retVal)
	return retVal;
    if (out.b.size != plain.b.size ||
	memcmp(out.b.buffer, plain.b.buffer, plain.b.size) != 0)
	return TPM_RC_FAILURE;

    /* sign + verify */
    CryptoRand_DRBG_Generate(NULL, digest.t.buffer, digest.t.size);
    retVal = CryptoRsa_Sign(&sigOut, key, &digest, NULL);
    if (retVal)
	return retVal;
    return CryptoRsa_ValidateSignature(&sigOut, key, &digest);
}									// libtpms added end


//*** CryptoRsa_GenerateKey()
// Generate an RSA key from a provided seed
/*(See part 1 specification)
//  The formulation is:
//      KDFa(hash, seed, label, Name, Counter, bits)
//  Where:
//      hash        the nameAlg from the public template
//      seed        a seed (will be a primary seed for a primary key)
//      label       a distinguishing label including vendor ID and
//                  vendor-assigned part number for the TPM.
//      Name        the nameAlg from the template and the hash of the template
//                  using nameAlg.
//      Counter     a 32-bit integer that is incremented each time the KDF is
//                  called in order to produce a specific key. This value
//                  can be a 32-bit integer in host format and does not need
//                  to be put in canonical form.
//      bits        the number of bits needed for the key.
//  The following process is implemented to find a RSA key pair:
//  1. pick a random number with enough bits from KDFa as a prime candidate
//  2. set the first two significant bits and the least significant bit of the
//     prime candidate
//  3. check if the number is a prime. if not, pick another random number
//  4. Make sure the difference between the two primes are more than 2^104.
//     Otherwise, restart the process for the second prime
//  5. If the counter has reached its maximum but we still can not find a valid
//     RSA key pair, return an internal error. This is an artificial bound.
//     Other implementation may choose a smaller number to indicate how many
//     times they are willing to try.
*/
//  Return Type: TPM_RC
//      TPM_RC_CANCELED     operation was canceled
//      TPM_RC_RANGE        public exponent is not supported
//      TPM_RC_VALUE        could not find a prime using the provided parameters
LIB_EXPORT TPM_RC CryptoRsa_GenerateKey(
    TPMT_PUBLIC*    publicArea,
    TPMT_SENSITIVE* sensitive,
    OBJECT*         rsaKey,      // libtpms added IN/OUT: The object structure in which the key is created.
    RAND_STATE*     rand  // IN: if not NULL, the deterministic
                          //     RNG state
)
{
    UINT32 i;
    CRYPT_RSA_VAR(bnD);
    CRYPT_RSA_VAR(bnN);
    CRYPT_INT_WORD(bnPubExp);
    UINT32 e /*= publicArea->parameters.rsaDetail.exponent*/;	// libtpms: e initialized again later
    int    keySizeInBits;
    TPM_RC retVal = TPM_RC_NO_RESULT;
    NEW_PRIVATE_EXPONENT(Z);
    //
    pAssert(CryptoMath_IsZero(Z->Q)); // libtpms added: Z->Q must be Zero
    pAssert(publicArea == &rsaKey->publicArea && sensitive == &rsaKey->sensitive); // libtpms added: consistency check

    // Need to make sure that the caller did not specify an exponent that is
    // not supported
    e = publicArea->parameters.rsaDetail.exponent;
    if(e == 0)
        e = RSA_DEFAULT_PUBLIC_EXPONENT;
    else
    {
        if(e < 65537)
            ERROR_EXIT(TPM_RC_RANGE);
        // Check that e is prime
        if(!IsPrimeInt(e))
            ERROR_EXIT(TPM_RC_RANGE);
    }
    CryptoMath_SetWord(bnPubExp, e);

    // check for supported key size.
    keySizeInBits = publicArea->parameters.rsaDetail.keyBits;
    if(((keySizeInBits % 1024) != 0)
       || (keySizeInBits > MAX_RSA_KEY_BITS)  // this might be redundant, but...
       || (keySizeInBits == 0))
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    // Set the prime size for instrumentation purposes
    INSTRUMENT_SET(PrimeIndex, PRIME_INDEX(keySizeInBits / 2));

#  if SIMULATION && USE_RSA_KEY_CACHE
    if(GET_CACHED_KEY(publicArea, sensitive, rand))
        return TPM_RC_SUCCESS;
#  endif

    // Make sure that key generation has been tested
    TPM_DO_SELF_TEST(TPM_ALG_NULL);
    // Need to initialize the privateExponent structure			// libtpms added begin
    RsaInitializeExponentOld(&rsaKey->privateExponent);
#if USE_OPENSSL_FUNCTIONS_RSA
    if (rand == NULL) {
        retVal = OpenSSLCryptRsaGenerateKey(rsaKey, e, keySizeInBits);
        goto pct;
    }
#endif									// libtpms added end

    // The prime is computed in P. When a new prime is found, Q is checked to
    // see if it is zero.  If so, P is copied to Q and a new P is found.
    // When both P and Q are non-zero, the modulus and
    // private exponent are computed and a trial encryption/decryption is
    // performed.  If the encrypt/decrypt fails, assume that at least one of the
    // primes is composite. Since we don't know which one, set Q to zero and start
    // over and find a new pair of primes.

    for(i = 1; (retVal == TPM_RC_NO_RESULT) && (i != 100); i++)
    {
        if(_plat__IsCanceled())
            ERROR_EXIT(TPM_RC_CANCELED);

        if(TpmRsa_GeneratePrimeForRSA(Z->P, keySizeInBits / 2, e, rand)
           == TPM_RC_FAILURE)
        {
            retVal = TPM_RC_FAILURE;
            goto Exit;
        }

        INSTRUMENT_INC(PrimeCounts[PrimeIndex]);

        // If only one prime is generated so far, get a second one.
        if(CryptoMath_IsZero(Z->Q))
        {
            // copy p to q and compute another prime in p
            VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_Copy(Z->Q, Z->P));
            continue;
        }

        // Compute difference, need to do it this way because the big numbers
        // are only positive values
        if(CryptoMath_UnsignedCmp(Z->P, Z->Q) < 0)
        {
            VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_Subtract(bnD, Z->Q, Z->P));
        }
        else
        {
            VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_Subtract(bnD, Z->P, Z->Q));
        }

        // FIPS 186-5; Appendix A.1.1 has a prime criteria list.
        // Requirement 2.d on key-pair generation requires the
        // two primes differ by at least 100 high-order bits.
        //             [(nlen / 2) - 100]
        // |p - q| > 2^
        // E.g. if nLen = 2048, then the difference between the primes
        // must be greater than 2^924, which means the most-significant-bit of
        // the delta must be >= 924. If it is less, try more primes.
        if(CryptoMath_MostSigBitNum(bnD) < 100)		// libtpms: keep older version (FIXME?)
        {
            continue;
        }

        // Try to form the public modulus and set the unique value
        VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_Multiply(bnN, Z->P, Z->Q));
        VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_IntTo2B(
            bnN, &publicArea->unique.rsa.b, (NUMBYTES)BITS_TO_BYTES(keySizeInBits)));
        // Make sure everything came out right. The MSb of the values must be one
        if(((publicArea->unique.rsa.t.buffer[0] & 0x80) == 0)
           || (publicArea->unique.rsa.t.size
               != (NUMBYTES)BITS_TO_BYTES(keySizeInBits)))
        {
            // This is fatal because RsaAdjustPrimeCandidate should have ensured this
            // never happens.
            FAIL(FATAL_ERROR_INTERNAL);
        }

        // Add the prime to the sensitive area				// libtpms added begin
        CryptoMath_IntTo2B(Z->P, &sensitive->sensitive.rsa.b,
                       (NUMBYTES)BITS_TO_BYTES(keySizeInBits) / 2);	// libtpms added end
        CryptoMath_Copy((Crypt_Int*)&rsaKey->privateExponent.Q, Z->Q);	// libtpms added: preserve Q

        // Make sure that we can form the private exponent values.
        // This is not fatal because MillerRabin is probibalistic and this
        // can fail if one of the numbers isn't really prime.
        if(!TpmRsaUtil_ComputePrivateExponent(bnPubExp, bnN, Z))
        {
            // If TpmRsaUtil_ComputePrivateExponent could not find an inverse for
            // Q, then copy P to Q and recompute P. If P is also zero,
            // then this will copy zero to zero, but both need to be
            // regenerated so this has a negligible perf impact.
            if(CryptoMath_IsZero(Z->Q))
                VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_Copy(Z->Q, Z->P));

            TPM_DEBUG_TRACEX("CreatePrivateExponent Failed");
            continue;
        }
        RsaSetExponentOld(&rsaKey->privateExponent, Z);	// libtpms added: preserve dP, dQ, qInv

        // Pack the private exponent into the sensitive area
        // VERIFY_CRYPTO_OR_EXIT_FALSE(					libtpms changed: never pack
        //    TpmRsaUtil_PackExponent(&sensitive->sensitive.rsa, Z));
        // Make sure everything came out right. The MSb of the values must be one
        if(((publicArea->unique.rsa.t.buffer[0] & 0x80) == 0)
           || ((sensitive->sensitive.rsa.t.buffer[0] & 0x80) == 0))
        {
            FAIL(FATAL_ERROR_INTERNAL);
        }

        retVal = TPM_RC_SUCCESS;
        // Do a trial encryption decryption if this is a signing key
        if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, sign))
        {
            TPM_DEBUG_TRACEX("Start Consistency Test");
            CRYPT_RSA_VAR(temp1);
            CRYPT_RSA_VAR(temp2);
            CRYPT_RSA_VAR(temp3);
            VERIFY_CRYPTO_OR_EXIT_FALSE(
                CryptoMath_GetRandomInRange(temp1, bnN, rand));

            // Encrypt with public exponent...
            VERIFY_CRYPTO_OR_EXIT_FALSE(
                CryptoMath_ModExp(temp2, temp1, bnPubExp, bnN));

            VERIFY_CRYPTO_OR_EXIT_FALSE(CryptoMath_Copy(temp3, temp2));
            // ...  then decrypt with private exponent
            VERIFY_CRYPTO_OR_EXIT_FALSE(TpmRsaUtil_PrivateKeyOp(temp2, bnN, Z));

            // If the starting and ending values are not the same,
            // start over )-;
            if(CryptoMath_UnsignedCmp(temp2, temp1) != 0)
            {
                CryptoMath_SetWord(Z->Q, 0);
                retVal = TPM_RC_NO_RESULT;
            }
        }

        if(retVal == TPM_RC_SUCCESS)
        {
#if 0			// libtpms added
            // Cache the private exponent for fast reloads.
            if(!TpmRsaUtil_StorePrivateExponentInCache(bnPubExp, bnN, Z)
               && _plat__InFailureMode())
            {
                return TPM_RC_FAILURE;
            }
#endif			// libtpms added
        }
    }
Exit:
    if(retVal == TPM_RC_SUCCESS)
	rsaKey->attributes.privateExp = SET;

#if USE_OPENSSL_FUNCTIONS_RSA			// libtpms added begin
 pct:
#endif
    if(retVal == TPM_RC_SUCCESS &&
        RuntimeProfileRequiresAttributeFlags(&g_RuntimeProfile,
                                             RUNTIME_ATTRIBUTE_PAIRWISE_CONSISTENCY_TEST)) {
        retVal = CryptRSAPairwiseConsistencyTest(rsaKey);
        if (retVal)
            retVal = TPM_RC_FAILURE;
    }						// libtpms added end
    // libtpms added begin: Z holds the generated RSA private key (primes P,
    // Q and their CRT parameters); clear it here rather than leaving it in
    // this stack frame. Harmless no-op on the OpenSSL key-generation path,
    // where Z is never populated.
    OPENSSL_cleanse(Z, sizeof(*Z));
    // libtpms added end
    return retVal;
}

#endif  // ALG_RSA
