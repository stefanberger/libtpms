// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "CryptoMlkem_Interface.h"
#include "tpm_public/TpmAlgorithmDefines.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>

#if ALG_MLKEM

//
// Declarations of internal helpers used elsewhere within this file.
//

// Load an ML-KEM keypair from seed as an OpenSSL PKEY.
// pkeyOut must be freed with EVP_PKEY_free afterward.
TPM_RC OsslMlkemLoadExpandPKeyFromSeed(
    // IN: The seed
    TPM2B_PRIVATE_KEY_MLKEM* seed,
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // OUT: The loaded key
    EVP_PKEY** pkeyOut);

// Load an ML-KEM public key as an OpenSSL PKEY.
// pkeyOut must be freed with EVP_PKEY_free afterward.
TPM_RC OsslMlkemImportPublicKey(
    // IN: the public key
    TPM2B_PUBLIC_KEY_MLKEM* publicKey,
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // OUT: The loaded key
    EVP_PKEY** pkeyOut);

//
// Implementations of interface functions from CryptoMlkem_Interface.h.
//

//*** CryptoMlkem_LibInit()
// This function is called by _TPM_Init do perform the initialization operations for
// the library.
LIB_EXPORT BOOL CryptoMlkem_LibInit(void)
{
    return TRUE;
}

//*** CryptoMlkem_LibStartup()
// This function is called by TPM2_Startup().
LIB_EXPORT BOOL CryptoMlkem_LibStartup(void)
{
    return TRUE;
}

#if SIMULATION
//*** CryptoMlkem_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoMlkem_LibSimulationEnd(void)
{
}
#endif  // SIMULATION

//*** CryptoMlkem_Encapsulate()
// Performs ML-KEM encapsulation.
//
//  Return Type: TPM_RC
//
LIB_EXPORT TPM_RC CryptoMlkem_Encapsulate(
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // IN: the (public) key used for encapsulation
    TPM2B_PUBLIC_KEY_MLKEM* key,
    // IN: if not NULL, the deterministic RNG state. If NULL, the default DRBG
    // state will be used instead.
    RAND_STATE* rand,
    // OUT: the encrypted data
    TPM2B_KEM_CIPHERTEXT* ciphertextOut,
    // OUT: the shared secret
    TPM2B_SHARED_SECRET* sharedSecretOut)
{
    TPM_RC              retVal = TPM_RC_SUCCESS;
    TPM2B_SHARED_SECRET entropy;

    TPM_DO_SELF_TEST(TPM_ALG_MLKEM);

    // Get the entropy we're going to use to generate the key.
    // Generate it in-place into the sensitive structure.
    CryptoRand_DRBG_Generate(rand, &entropy.t.buffer[0], 32);
    // CryptoRand_DRBG_Generate can enter failure mode, so we have to check here.
    if(_plat__InFailureMode())
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    entropy.t.size = 32;

    retVal         = CryptoMlkem_Internal_EncapsulateDerandomized(
        parameterSet, key, &entropy.b, ciphertextOut, sharedSecretOut);

Exit:
    return retVal;
}

//*** CryptoMlkem_Decapsulate()
// Performs ML-KEM decapsulation.
//
//  Return Type: TPM_RC
//      TPM_RC_SIZE        'cInSize' is not the same as the size of the public
//                          modulus of 'key'; or numeric value of the encrypted
//                          data is greater than the modulus
//      TPM_RC_VALUE       'dOutSize' is not large enough for the result
//      TPM_RC_SCHEME      'padType' is not supported
//
LIB_EXPORT TPM_RC CryptoMlkem_Decapsulate(
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // IN: the (private) key to use for decapsulation
    TPM2B_PRIVATE_KEY_MLKEM* key,
    // IN: the ciphertext to decapsulate
    TPM2B_KEM_CIPHERTEXT* ciphertext,
    // OUT: the decapsulated shared secret
    TPM2B_SHARED_SECRET* sharedSecretOut)
{
    TPM_RC        retVal = TPM_RC_SUCCESS;
    int           err    = 0;
    EVP_PKEY*     pkey   = NULL;
    EVP_PKEY_CTX* ctx    = NULL;
    size_t        ssSize = sizeof(sharedSecretOut->t.buffer);

    TPM_DO_SELF_TEST(TPM_ALG_MLKEM);

    // Load the key.
    retVal = OsslMlkemLoadExpandPKeyFromSeed(key, parameterSet, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    // Initialize the ML-KEM context.
    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if(ctx == NULL)
    {
        TPM_DEBUG_PRINT("EVP_PKEY_CTX_new_id returned NULL");
        ERROR_EXIT(TPM_RC_PARMS);
    }

    err = EVP_PKEY_decapsulate_init(ctx, NULL);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_decapsulate_init returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }

    // Decapsulate the ciphertext.
    err = EVP_PKEY_decapsulate(ctx,
                               sharedSecretOut->t.buffer,
                               &ssSize,
                               ciphertext->t.buffer,
                               ciphertext->t.size);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_decapsulate returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }
    pAssert(ssSize == MLKEM_SHARED_SECRET_SIZE);

    sharedSecretOut->t.size = (UINT16)ssSize;

Exit:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);

    return retVal;
}

//*** CryptoMlkem_GenerateKey()
// Generate an ML-KEM key from a seed generated by rand.
//  Return Type: TPM_RC
//      TPM_RC_PARMS        parameter set not supported
LIB_EXPORT TPM_RC CryptoMlkem_GenerateKey(
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // IN: if not NULL, the deterministic RNG state. If NULL, the default DRBG
    // state will be used instead.
    RAND_STATE* rand,
    // OUT: The generated public key
    TPM2B_PUBLIC_KEY_MLKEM* publicKeyOut,
    // OUT: The generated private key (seed)
    TPM2B_PRIVATE_KEY_MLKEM* privateSeedOut)
{
    TPM_RC retVal = TPM_RC_SUCCESS;

    TPM_DO_SELF_TEST(TPM_ALG_MLKEM);

    // Get the entropy we're going to use to generate the key.
    // Generate it in-place into the sensitive structure.
    CryptoRand_DRBG_Generate(
        rand, &privateSeedOut->t.buffer[0], MLKEM_PRIVATE_KEY_SEED_SIZE);
    // CryptoRand_DRBG_Generate can enter failure mode, so we have to check here.
    if(_plat__InFailureMode())
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    privateSeedOut->t.size = MLKEM_PRIVATE_KEY_SEED_SIZE;

    retVal                 = CryptoMlkem_Internal_GenerateKeyFromSeed(
        parameterSet, privateSeedOut, publicKeyOut);

Exit:
    // Since we used the sensitive buffer in-place to hold the seed, zero it out
    // if there was an error.
    if(retVal != TPM_RC_SUCCESS)
    {
        MemorySet(&privateSeedOut->t.buffer[0], 0, privateSeedOut->t.size);
    }

    return retVal;
}

//*** CryptoMlkem_ValidateKeyPair()
// Checks that a public key and a private seed are two halves of the same key.
// This provider has no cheaper route than regenerating the public key.
//  Return Type: TPM_RC
//      TPM_RC_BINDING      'publicKey' is not the key that 'seed' generates
//      TPM_RC_PARMS        parameter set not supported
LIB_EXPORT TPM_RC CryptoMlkem_ValidateKeyPair(
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // IN: The public key
    TPM2B_PUBLIC_KEY_MLKEM* publicKey,
    // IN: The private key (seed)
    TPM2B_PRIVATE_KEY_MLKEM* seed)
{
    TPM2B_PUBLIC_KEY_MLKEM computed;
    TPM_RC                 retVal;
    //
    retVal = CryptoMlkem_Internal_GenerateKeyFromSeed(parameterSet, seed, &computed);
    if(retVal != TPM_RC_SUCCESS)
    {
        return retVal;
    }

    if(!MemoryEqual2B(&publicKey->b, &computed.b))
    {
        return TPM_RC_BINDING;
    }

    return TPM_RC_SUCCESS;
}

//
// Implementations of private-except-for-testing functions.
//

LIB_EXPORT TPM_RC CryptoMlkem_Internal_GenerateKeyFromSeed(
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // IN: The seed
    TPM2B_PRIVATE_KEY_MLKEM* seed,
    // OUT: The generated public key
    TPM2B_PUBLIC_KEY_MLKEM* publicKeyOut)
{
    TPM_RC    retVal  = TPM_RC_SUCCESS;
    int       err     = 0;
    EVP_PKEY* pkey    = NULL;
    size_t    pubSize = 0;

    // Load the key
    retVal = OsslMlkemLoadExpandPKeyFromSeed(seed, parameterSet, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    // Extract the public key
    err = EVP_PKEY_get_octet_string_param(
        pkey, "pub", &publicKeyOut->t.buffer[0], MAX_MLKEM_PUB_SIZE, &pubSize);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_get_octet_string_param (pub) returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }

    switch(parameterSet)
    {
#if MLKEM_512
        case TPM_MLKEM_PARMS_512:
            pAssert_RC(pubSize == MLKEM_512_PUB_SIZE);
            break;
#endif  // MLKEM_512
#if MLKEM_768
        case TPM_MLKEM_PARMS_768:
            pAssert_RC(pubSize == MLKEM_768_PUB_SIZE);
            break;
#endif  // MLKEM_512
#if MLKEM_1024
        case TPM_MLKEM_PARMS_1024:
            pAssert_RC(pubSize == MLKEM_1024_PUB_SIZE);
            break;
#endif  // MLKEM_512
        default:
            TPM_DEBUG_PRINTF("Invalid parameter set ID %d in "
                             "CryptoMlkem_Internal_GenerateKeyFromSeed\n",
                             parameterSet);
            FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    publicKeyOut->t.size = (UINT16)pubSize;

Exit:
    EVP_PKEY_free(pkey);

    return retVal;
}

LIB_EXPORT TPM_RC CryptoMlkem_Internal_EncapsulateDerandomized(
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // IN: the (public) key used for encapsulation
    TPM2B_PUBLIC_KEY_MLKEM* key,
    // IN: Entropy to use for encapsulation
    TPM2B* entropy,
    // OUT: the encrypted data
    TPM2B_KEM_CIPHERTEXT* ciphertextOut,
    // OUT: the shared secret
    TPM2B_SHARED_SECRET* sharedSecretOut)
{
    TPM_RC        retVal         = TPM_RC_SUCCESS;
    int           err            = 0;
    EVP_PKEY*     pkey           = NULL;
    EVP_PKEY_CTX* ctx            = NULL;
    OSSL_PARAM    encapsParams[] = {
        // Use the provided entropy for the encapsulation.
        OSSL_PARAM_construct_octet_string(
            OSSL_KEM_PARAM_IKME, entropy->buffer, entropy->size),
        OSSL_PARAM_construct_end(),
    };
    size_t ctSize = sizeof(ciphertextOut->t.buffer);
    size_t ssSize = sizeof(sharedSecretOut->t.buffer);

    // Load the key.
    retVal = OsslMlkemImportPublicKey(key, parameterSet, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    // Initialize the ML-KEM context.
    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if(ctx == NULL)
    {
        TPM_DEBUG_PRINT("EVP_PKEY_CTX_new_id returned NULL");
        ERROR_EXIT(TPM_RC_PARMS);
    }

    err = EVP_PKEY_encapsulate_init(ctx, encapsParams);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_encapsulate_init returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }

    err = EVP_PKEY_encapsulate(ctx,
                               &ciphertextOut->t.buffer[0],
                               &ctSize,
                               &sharedSecretOut->t.buffer[0],
                               &ssSize);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_encapsulate returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }
    pAssert(ssSize == MLKEM_SHARED_SECRET_SIZE);
    switch(parameterSet)
    {
#if MLKEM_512
        case TPM_MLKEM_PARMS_512:
            pAssert_RC(ctSize == MLKEM_512_CT_SIZE);
            break;
#endif  // MLKEM_512
#if MLKEM_768
        case TPM_MLKEM_PARMS_768:
            pAssert_RC(ctSize == MLKEM_768_CT_SIZE);
            break;
#endif  // MLKEM_512
#if MLKEM_1024
        case TPM_MLKEM_PARMS_1024:
            pAssert_RC(ctSize == MLKEM_1024_CT_SIZE);
            break;
#endif  // MLKEM_512
        default:
            TPM_DEBUG_PRINTF("Invalid parameter set ID %d in "
                             "CryptoMlkem_Internal_EncapsulateDerandomized\n",
                             parameterSet);
            FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    ciphertextOut->t.size   = (UINT16)ctSize;
    sharedSecretOut->t.size = (UINT16)ssSize;

Exit:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);

    return retVal;
}

//
// Implementations of fully private internal functions.
//

TPM_RC OsslMlkemLoadExpandPKeyFromSeed(
    // IN: The seed
    TPM2B_PRIVATE_KEY_MLKEM* seed,
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // OUT: The loaded key
    EVP_PKEY** pkeyOut)
{
    TPM_RC        retVal         = TPM_RC_SUCCESS;
    int           err            = 0;
    EVP_PKEY_CTX* ctx            = NULL;
    EVP_PKEY*     pkey           = NULL;
    int           parameterSetId = 0;

    switch(parameterSet)
    {
#if MLKEM_512
        case TPM_MLKEM_PARMS_512:
            parameterSetId = NID_ML_KEM_512;
            break;
#endif  // MLKEM_512
#if MLKEM_768
        case TPM_MLKEM_PARMS_768:
            parameterSetId = NID_ML_KEM_768;
            break;
#endif  // MLKEM_768
#if MLKEM_1024
        case TPM_MLKEM_PARMS_1024:
            parameterSetId = NID_ML_KEM_1024;
            break;
#endif  // MLKEM_1024
        default:
            // Unsupported parameter set.
            TPM_DEBUG_PRINTF("Unsupported ML-KEM parameter set 0x%0x\n",
                             parameterSet);
            ERROR_EXIT(TPM_RC_PARMS);
    }

    ctx = EVP_PKEY_CTX_new_id(parameterSetId, NULL);
    if(ctx == NULL)
    {
        TPM_DEBUG_PRINT("EVP_PKEY_CTX_new_id returned NULL");
        ERROR_EXIT(TPM_RC_PARMS);
    }

    err = EVP_PKEY_keygen_init(ctx);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_keygen_init returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }

    // Tell OpenSSL to use the seed to (re)generate the key.
    OSSL_PARAM seedParam[] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ML_KEM_SEED, seed->b.buffer, seed->b.size),
        OSSL_PARAM_construct_end(),
    };

    err = EVP_PKEY_CTX_set_params(ctx, seedParam);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_CTX_set_params (seed) returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }

    // Generate the OpenSSL expanded key.
    err = EVP_PKEY_keygen(ctx, &pkey);
    if(err <= 0)
    {
        TPM_DEBUG_PRINTF("EVP_PKEY_keygen returned %d\n", err);
        ERROR_EXIT(TPM_RC_PARMS);
    }

    // Success! We can return the key to the caller. They have to free it now.
    *pkeyOut = pkey;
    pkey     = NULL;

Exit:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return retVal;
}

TPM_RC OsslMlkemImportPublicKey(
    // IN: the public key
    TPM2B_PUBLIC_KEY_MLKEM* publicKey,
    // IN: The parameter set
    TPMI_MLKEM_PARMS parameterSet,
    // OUT: The loaded key
    EVP_PKEY** pkeyOut)
{
    TPM_RC    retVal         = TPM_RC_SUCCESS;
    EVP_PKEY* pkey           = NULL;
    int       parameterSetId = 0;

    switch(parameterSet)
    {
#if MLKEM_512
        case TPM_MLKEM_PARMS_512:
            parameterSetId = NID_ML_KEM_512;
            break;
#endif  // MLKEM_512
#if MLKEM_768
        case TPM_MLKEM_PARMS_768:
            parameterSetId = NID_ML_KEM_768;
            break;
#endif  // MLKEM_768
#if MLKEM_1024
        case TPM_MLKEM_PARMS_1024:
            parameterSetId = NID_ML_KEM_1024;
            break;
#endif  // MLKEM_1024
        default:
            // Unsupported parameter set.
            TPM_DEBUG_PRINTF("Unsupported ML-KEM parameter set 0x%0x\n",
                             parameterSet);
            ERROR_EXIT(TPM_RC_PARMS);
    }

    pkey = EVP_PKEY_new_raw_public_key(
        parameterSetId, NULL, publicKey->t.buffer, publicKey->t.size);
    if(pkey == NULL)
    {
        TPM_DEBUG_PRINT("EVP_PKEY_new_raw_public_key returned NULL");
        ERROR_EXIT(TPM_RC_PARMS);
    }

    // Success! We can return the key to the caller. They have to free it now.
    *pkeyOut = pkey;
    pkey     = NULL;

Exit:
    EVP_PKEY_free(pkey);

    return retVal;
}

#endif  // ALG_MLKEM
