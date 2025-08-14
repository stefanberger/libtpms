
//** Introduction
//
// This file contains implementation of cryptographic primitives for RSA.
// Vendors may replace the implementation in this file with their own library
// functions.

//**  Includes

#include "CryptRsaLib.h"
#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

#if ALG_RSA

//**  Obligatory Initialization Functions

//*** CryptRsaInitReference()
// Function called at _TPM_Init().
BOOL CryptRsaInitReference(void)
{
    return TRUE;
}

//*** CryptRsaStartupReference()
// Function called at TPM2_Startup()
BOOL CryptRsaStartupReference(void)
{
    return TRUE;
}

#if !USE_OPENSSL_FUNCTIONS_RSA         // libtpms added

//*** RSAEPReference()
// This function performs the RSAEP operation defined in PKCS#1v2.1. It is
// an exponentiation of a value ('m') with the public exponent ('e'), modulo
// the public ('n').
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE     number to exponentiate is larger than the modulus
//
TPM_RC RSAEPReference(
    TPM2B* dInOut,  // IN: size of the encrypted block and the size of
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
    return ModExpB(dInOut->size,
                   dInOut->buffer,
                   dInOut->size,
                   dInOut->buffer,
                   e2B.t.size,
                   e2B.t.buffer,
                   key->publicArea.unique.rsa.t.size,
                   key->publicArea.unique.rsa.t.buffer);
}

//*** RSADPRef()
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
TPM_RC RSADPReference(TPM2B*  inOut,  // IN/OUT: the value to encrypt
                      OBJECT* key     // IN: the key
)
{
    CRYPT_RSA_INITIALIZED(bnM, inOut);
    CRYPT_RSA_INITIALIZED(bnN, &key->publicArea.unique.rsa);
    NEW_PRIVATE_EXPONENT(Z);

    if(UnsignedCompareB(inOut->size,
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
        if(CryptRsaLoadPrivateExponent(&key->publicArea, &key->sensitive, key)
           != TPM_RC_SUCCESS)
            return TPM_RC_BINDING;
    }
    GOTO_ERROR_UNLESS(TpmMath_IntFrom2B(Z->P, &key->sensitive.sensitive.rsa.b) != NULL);
    RsaSetExponentFromOld(Z, &key->privateExponent);
    // GOTO_ERROR_UNLESS(UnpackExponent(&key->sensitive.sensitive.rsa, Z));	// libtpms changed end
    GOTO_ERROR_UNLESS(TpmRsaUtil_PrivateKeyOp(bnM, bnN, Z));
    GOTO_ERROR_UNLESS(TpmMath_IntTo2B(bnM, inOut, inOut->size));
    return TPM_RC_SUCCESS;
Error:
    return TPM_RC_FAILURE;
}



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
LIB_EXPORT TPM_RC CryptRsaEncryptReference(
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
        retVal = TpmRsa_RSAEP(&cOut->b, key);
Exit:
    return retVal;
}

//*** CryptRsaDecryptReference()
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
LIB_EXPORT TPM_RC CryptRsaDecryptReference(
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
    retVal = TpmRsa_RSADP(cIn, key);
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

//*** CryptRsaSignReference()
// This function is used to generate an RSA signature of the type indicated in
// 'scheme'.
//
//  Return Type: TPM_RC
//      TPM_RC_SCHEME       'scheme' or 'hashAlg' are not supported
//      TPM_RC_VALUE        'hInSize' does not match 'hashAlg' (for RSASSA)
//
LIB_EXPORT TPM_RC CryptRsaSignReference(
    TPMT_SIGNATURE* sigOut,
    OBJECT*         key,  // IN: key to use
    TPM2B_DIGEST*   hIn,  // IN: the digest to sign
    RAND_STATE*     rand  // IN: the random number generator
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
        retVal = TpmRsa_RSADP(&sigOut->signature.rsapss.sig.b, key);
    }
    return retVal;
}

//*** CryptRsaValidateSignatureReference()
// This function is used to validate an RSA signature. If the signature is valid
// TPM_RC_SUCCESS is returned. If the signature is not valid, TPM_RC_SIGNATURE is
// returned. Other return codes indicate either parameter problems or fatal errors.
//
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE    the signature does not check
//      TPM_RC_SCHEME       unsupported scheme or hash algorithm
//
LIB_EXPORT TPM_RC CryptRsaValidateSignatureReference(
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
    retVal = TpmRsa_RSAEP(&sig->signature.rsassa.sig.b, key);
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


#endif

#endif  // ALG_RSA
