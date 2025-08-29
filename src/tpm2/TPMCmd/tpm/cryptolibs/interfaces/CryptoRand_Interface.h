// SPDX-License-Identifier: BSD-2-Clause

// This is the interface expected of the Random Crypto Library.

#ifndef _CRYPTOLIBS_RAND_INTERFACE_H_
#define _CRYPTOLIBS_RAND_INTERFACE_H_

#include <tpm_public/tpm_public.h>
#include <tpm_public/prototypes/TpmFail_fp.h>
#include <tpm_public/TpmAlgorithmDefines.h>
#include <tpm_public/GpMacros.h>  // requires TpmFail_fp.h
#include <tpm_public/Capabilities.h>
#include <tpm_public/TpmTypes.h>  // requires capabilities & GpMacros

// Types relied upon by this interface are expected to be defined in an
// crypto-implementation-specific header file called "${RAND_LIB}/RandTypes.h"
#ifndef RAND_LIB
#  error RAND_LIB required
#endif
//#include LIB_INCLUDE(RAND_LIB, RandTypes.h)
#include <RandRef/RandTypes.h>

//
// Library initialization
//

//*** CryptoRand_LibStartup()
// This function is called when TPM_Startup is executed. This function always returns
// TRUE.
LIB_EXPORT BOOL CryptoRand_LibStartup(void);

//**** CryptoRand_LibInit()
// This function is called when _TPM_Init is being processed.
//
//  Return Type: BOOL
//      TRUE(1)         success
//      FALSE(0)        failure
LIB_EXPORT BOOL CryptoRand_LibInit(void);

//*** CryptoRand_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoRand_LibSimulationEnd(void);

//
// Random number generation
//

//*** CryptoRand_Generate()
// Generate a 'randomSize' number or random bytes.
LIB_EXPORT UINT16 CryptoRand_Generate(UINT16 randomSize, BYTE* buffer);

//*** CryptoRand_Stir()
// This function is used to cause a reseed. A DRBG_SEED amount of entropy is
// collected from the hardware and then additional data is added.
//
//  Return Type: TPM_RC
//      TPM_RC_NO_RESULT        failure of the entropy generator
LIB_EXPORT TPM_RC CryptoRand_Stir(UINT16 additionalDataSize, BYTE* additionalData);

//
// DRBG initialization
//

//*** CryptoRand_DRBG_Instantiate()
// This is CTR_TpmRand_DRBG_Instantiate_algorithm() from [SP 800-90A 10.2.1.3.1].
// This is called when a the TPM DRBG is to be instantiated. This is
// called to instantiate a DRBG used by the TPM for normal
// operations.
//
//  Return Type: BOOL
//      TRUE(1)         instantiation succeeded
//      FALSE(0)        instantiation failed
LIB_EXPORT BOOL CryptoRand_DRBG_Instantiate(
    DRBG_STATE* drbgState,       // OUT: the instantiated value
    UINT16      pSize,           // IN: Size of personalization string
    BYTE*       personalization  // IN: The personalization string
);

//*** CryptoRand_DRBG_InstantiateSeeded()
// This function is used to instantiate a random number generator from seed values.
// The nominal use of this generator is to create sequences of pseudo-random
// numbers from a seed value.
//
// Return Type: TPM_RC
//  TPM_RC_FAILURE      DRBG self-test failure
LIB_EXPORT TPM_RC CryptoRand_DRBG_InstantiateSeeded(
    DRBG_STATE*  drbgState,  // IN/OUT: buffer to hold the state
    const TPM2B* seed,       // IN: the seed to use
    const TPM2B* purpose,    // IN: a label for the generation process.
    const TPM2B* name,       // IN: name of the object
    const TPM2B* additional, // IN: additional data
    SEED_COMPAT_LEVEL seedCompatLevel// IN: compatibility level (associated with seed); libtpms added
);

//*** CryptoRand_DRBG_InstantiateSeededKdf()
// This function is used to instantiate a KDF-based RNG. This is used for derivations.
// This function always returns TRUE.
LIB_EXPORT BOOL CryptoRand_DRBG_InstantiateSeededKdf(
    KDF_STATE*   state,    // OUT: buffer to hold the state
    TPM_ALG_ID   hashAlg,  // IN: hash algorithm
    TPM_ALG_ID   kdf,      // IN: the KDF to use
    TPM2B*       seed,     // IN: the seed to use
    const TPM2B* label,    // IN: a label for the generation process.
    TPM2B*       context,  // IN: the context value
    UINT32       limit     // IN: Maximum number of bits from the KDF
);

//*** CryptoRand_DRBG_Uninstantiate()
// This is Uninstantiate_function() from [SP 800-90A 9.4].
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE        not a valid state
LIB_EXPORT TPM_RC CryptoRand_DRBG_Uninstantiate(
    DRBG_STATE* drbgState  // IN/OUT: working state to erase
);

//
// DRBG operations
//

//*** CryptoRand_DRBG_AdditionalData()
// Function to reseed the DRBG with additional entropy. This is normally called
// before computing the protection value of a primary key in the Endorsement
// hierarchy.
LIB_EXPORT void CryptoRand_DRBG_AdditionalData(
    DRBG_STATE* drbgState,      // IN:OUT state to update
    TPM2B*      additionalData  // IN: value to incorporate
);

//*** CryptoRand_DRBG_GetEntropy()
// Even though this implementation never fails, it may get blocked
// indefinitely long in the call to get entropy from the platform
// (TpmRand_DRBG_GetEntropy32()).
// This function is only used during instantiation of the DRBG for
// manufacturing and on each start-up after an non-orderly shutdown.
//
//  Return Type: BOOL
//      TRUE(1)         requested entropy returned
//      FALSE(0)        entropy Failure
BOOL CryptoRand_DRBG_GetEntropy(
    UINT32 requiredEntropy,  // IN: requested number of bytes of full
                             //     entropy
    BYTE* entropy            // OUT: buffer to return collected entropy
);

//*** CryptoRand_DRBG_Generate()
// This function generates a random sequence according SP800-90A.
// If 'random' is not NULL, then 'randomSize' bytes of random values are generated.
// If 'random' is NULL or 'randomSize' is zero, then the function returns
// zero without generating any bits or updating the reseed counter.
// This function returns the number of bytes produced which could be less than the
// number requested if the request is too large ("too large" is implementation
// dependent.)
LIB_EXPORT UINT16 CryptoRand_DRBG_Generate(
    RAND_STATE* state,
    BYTE*       random,     // OUT: buffer to receive the random values
    UINT16      randomSize  // IN: the number of bytes to generate
);

// libtpms added begin
LIB_EXPORT SEED_COMPAT_LEVEL
DRBG_GetSeedCompatLevel(
               RAND_STATE     *state          // IN
              );
// libtpms added end

#endif  // __CRYPTOLIBS_RAND_INTERFACE_H_
