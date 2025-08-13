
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

#endif

#endif  // ALG_RSA
