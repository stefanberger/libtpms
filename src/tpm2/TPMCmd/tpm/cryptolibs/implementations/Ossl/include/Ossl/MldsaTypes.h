// SPDX-License-Identifier: BSD-2-Clause

#ifndef _CRYPTOLIBS_OSSL_MLDSATYPES_H_
#define _CRYPTOLIBS_OSSL_MLDSATYPES_H_

#include "Tpm.h"
#include <openssl/evp.h>

// This crypto backend fully supports ML-DSA External Mu
// (i.e., CryptoMldsa_SignExternalMu and CryptoMldsa_VerifyExternalMu).
#define MLDSA_SIGN_EXTERNAL_MU_SUPPORTED   YES
#define MLDSA_VERIFY_EXTERNAL_MU_SUPPORTED YES

// Interface types for ML-DSA

#if OPENSSL_VERSION_NUMBER >= 0x40000000L && 0		// libtpms added: Use one common marshalling format

// OpenSSL 4.0.0 introduced EVP_MD_CTX_serialize and EVP_MD_CTX_deserialize,
// which we can use to implement clean SHAKE context marshal/unmarshal for
// running ML-DSA computations. Thus, for new enough OpenSSL,
// OPENSSL_EXPORTED_SHAKE_STATE is just a buffer that is known to be big enough
// to be used with EVP_MD_CTX_serialize and EVP_MD_CTX_deserialize.

// Serialized OpenSSL SHAKE256 context state for OpenSSL 4.x+.
typedef struct
{
    // The number of serialized bytes in data.
    UINT32 length;
    // Buffer holding the serialized EVP_MD_CTX state from EVP_MD_CTX_serialize.
    // Note: this number is an estimate based on the size of a SHAKE context
    // returned by EVP_MD_CTX_serialize from OpenSSL 4.1.0, which was observed to be 424.
    // Rounding up to 512 gives a little headroom.
    BYTE data[512];
} OPENSSL_EXPORTED_SHAKE_STATE;
#else
// Internal OpenSSL SHAKE256 state. Based on a similar hack done for Bignum.h.
// Confirmed to be safe for every tested version of OpenSSL prior to 4.0.0.
typedef struct
{
    // The 5-by-5 array of UINT64s which OpenSSL calls A, memcpy'd to a flat byte buffer.
#if 0		// libtpms added
    BYTE aArray[200];
#else		// libtpms added begin
    UINT64 A[5][5];
#endif		// libtpms added end
    // The number of bytes in nextBlockBuffer.
    UINT32 nextBlockBufferSize;
    // OpenSSL caches up to 200-32 bytes of pending writes to the running Keccak.
    // Note: this is distinct from SHAKE256's block size of 64: SHAKE256 is
    // implemented on top of Keccak.
    BYTE nextBlockBuffer[168];
} OPENSSL_EXPORTED_SHAKE_STATE;
#endif  // OPENSSL_VERSION_NUMBER

// A running ML-DSA signature sequence's state.
// In the OpenSSL implementation, this is a mu (μ) value according to FIPS 140
// Algorithm 7 (ML-DSA.Sign_internal) line 6.
// We also track the Name of the key that was used to initialize the state.
typedef struct
{
    // The running SHAKE256 context that will become mu.
    EVP_MD_CTX* shake256ctx;
} CRYPTO_MLDSA_SIGN_SEQUENCE_STATE;

// A serialized ML-DSA signature sequence.
// Since the OpenSSL implementation uses a mu (μ) value, we just have to
// serialize the SHAKE256 state.
typedef struct
{
    OPENSSL_EXPORTED_SHAKE_STATE shakeState;
} CRYPTO_MLDSA_EXPORTED_SIGN_SEQUENCE_STATE;

// We use a mu (μ) value for both signing and verification sequences.
typedef CRYPTO_MLDSA_SIGN_SEQUENCE_STATE CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE;
typedef CRYPTO_MLDSA_EXPORTED_SIGN_SEQUENCE_STATE
    CRYPTO_MLDSA_EXPORTED_VERIFY_SEQUENCE_STATE;

#endif  // _CRYPTOLIBS_OSSL_MLDSATYPES_H_
