// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
// This file contains OpenSSL specific functions called by TpmBigNum library to provide
// the TpmBigNum + OpenSSL math support.

#ifndef _CRYPTOLIBS_OSSL_BIGNUM_H_
#define _CRYPTOLIBS_OSSL_BIGNUM_H_

#define MATH_LIB_OSSL

// Require TPM Big Num types
#if !defined(MATH_LIB_TPMBIGNUM) && !defined(OPENSSL_TPMBIGNUM)
#  error this OpenSSL Interface expects to be used from TpmBigNum
#endif

#include <TpmBigNum/BnValues.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/bn.h>

#if 0 // libtpms added
// OpenSSL 3.0 or better is required.
// If PQC support is desired, then OpenSSL 3.5 or better is required.
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#  error Unsupported OpenSSL version. Please update to OpenSSL 3.0 or newer.
#endif  // OPENSSL_VERSION_NUMBER

#if OPENSSL_VERSION_NUMBER >= 0x40200000L
// Check the bignum_st definition against the one below and either update the
// version check or provide the new definition for this version.
#  error Untested OpenSSL version. Please check that the definition of bignum_st is unchanged and then update this check.
#endif  // OPENSSL_VERSION_NUMBER

// from crypto/bn/bn_local.h
struct bignum_st
{
    BN_ULONG* d;   /* Pointer to an array of 'BN_BITS2' bit
                                    * chunks. */
    int       top; /* Index of last used d +1. */
                   /* The next are internal book keeping for bn_expand. */
    int dmax;      /* Size of the d array. */
    int neg;       /* one if the number is negative */
    int flags;
};
#endif // libtpms added

#if USE_OPENSSL_FUNCTIONS_ECDSA				// libtpms added begin
# include <openssl/ecdsa.h>				// LibreSSL needs it
#endif

#if USE_EC_POINT_GET_AFFINE_COORDINATES_API
#  define EC_POINT_get_affine_coordinates_GFp EC_POINT_get_affine_coordinates
#  define EC_POINT_set_affine_coordinates_GFp EC_POINT_set_affine_coordinates
#endif							// libtpms added end

//** Macros and Defines

// Make sure that the library is using the correct size for a crypt word
#if defined THIRTY_TWO_BIT && (RADIX_BITS != 32)                \
    || ((defined SIXTY_FOUR_BIT_LONG || defined SIXTY_FOUR_BIT) \
        && (RADIX_BITS != 64))
#  error Ossl library is using different radix
#endif

// Allocate a local BIGNUM value. For the allocation, a bigNum structure is created
// as is a local BIGNUM. The bigNum is initialized and then the BIGNUM is
// set to reference the local value.
#if 0 					// libtpms added: unused
#define BIG_VAR(name, bits)      \
    BN_VAR(name##Bn, (bits));      \
    BIGNUM* name = BigInitialized(_##name	/* libtpms */	\
      , BnInit(name##Bn, BYTES_TO_CRYPT_WORDS(sizeof(_##name##Bn.d))))
#endif

// Allocate a BIGNUM and initialize with the values in a bigNum initializer
#define BIG_INITIALIZED(name, initializer) \
    BIGNUM* _##name = BN_new();					/* libtpms */ \
    BIGNUM* name = BigInitialized(_##name, initializer);	/* libtpms */ \
    if (!name) { BN_free(_##name); _##name = NULL; }		/* libtpms */

typedef struct
{
    const TPMBN_ECC_CURVE_CONSTANTS* C;  // the TPM curve values
    EC_GROUP*                        G;  // group parameters
    BN_CTX* CTX;  // the context for the math (this might not be
                  // the context in which the curve was created>;
} OSSL_CURVE_DATA;

// Define the curve data type expected by the TpmBigNum library:
typedef OSSL_CURVE_DATA                     bigCurveData;

TPM_INLINE const TPMBN_ECC_CURVE_CONSTANTS* AccessCurveConstants(
    const bigCurveData* E)
{
    return E->C;
}

#include <Ossl/OsslSupport_fp.h>

// Start and end a context within which the OpenSSL memory management works
#define OSSL_ENTER() BN_CTX* CTX = OsslContextEnter()
#define OSSL_LEAVE() OsslContextLeave(CTX)

// Start and end a local stack frame within the context of the curve frame
#define ECC_ENTER() BN_CTX* CTX = OsslPushContext(E->CTX)
#define ECC_LEAVE() OsslPopContext(CTX)

#define BN_NEW() BnNewVariable(CTX)

#endif  // _CRYPTOLIBS_OSSL_BIGNUM_H_
