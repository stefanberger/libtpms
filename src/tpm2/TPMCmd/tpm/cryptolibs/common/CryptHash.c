// SPDX-License-Identifier: BSD-2-Clause

//** Description
//
// This file contains implementation of cryptographic functions for hashing.
//
//** Includes, Defines, and Types

#define _CRYPT_HASH_C_
#include "Tpm.h"
#include "OIDs.h"

//*** CryptoCommon_HashGetDigestSize()
// Returns the size of the digest produced by the hash. If 'hashAlg' is not a hash
// algorithm, the TPM will FAIL.
//  Return Type: UINT16
//   0       TPM_ALG_NULL
//   > 0     the digest size
//
LIB_EXPORT UINT16 CryptoCommon_HashGetDigestSize(
    TPM_ALG_ID hashAlg  // IN: hash algorithm to look up
)
{
    return CryptoHash_GetHashDef(hashAlg)->digestSize;
}

//*** CryptoCommon_HashGetBlockSize()
// Returns the size of the block used by the hash. If 'hashAlg' is not a hash
// algorithm, the TPM will FAIL.
//  Return Type: UINT16
//   0       TPM_ALG_NULL
//   > 0     the digest size
//
LIB_EXPORT UINT16 CryptoCommon_HashGetBlockSize(
    TPM_ALG_ID hashAlg  // IN: hash algorithm to look up
)
{
    return CryptoHash_GetHashDef(hashAlg)->blockSize;
}

#if 0		// libtpms added
//*** CryptoCommon_HashGetOid()
// This function returns a pointer to DER=encoded OID for a hash algorithm. All OIDs
// are full OID values including the Tag (0x06) and length byte.
LIB_EXPORT const BYTE* CryptoCommon_HashGetOid(TPM_ALG_ID hashAlg)
{
    return CryptoHash_GetHashDef(hashAlg)->OID;
}
#endif		// libtpms added

#if 0		// libtpms added
//***  CryptHashGetContextAlg()
// This function returns the hash algorithm associated with a hash context.
TPM_ALG_ID
CryptHashGetContextAlg(PHASH_STATE state  // IN: the context to check
)
{
    return state->hashAlg;
}
#endif		// libtpms added

//** State Modification Functions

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
)
{
    HASH_STATE state;
    CryptoHash_HashStart(&state, hashAlg);
    CryptoHash_DigestUpdate(&state, dataSize, data);
    return CryptoHash_HashEnd(&state, dOutSize, dOut);
}

//*** CryptoCommon_DigestUpdate2B()
// This function updates a digest (hash or HMAC) with a TPM2B.
//
// This function can be used for both HMAC and hash functions so the
// 'digestState' is void so that either state type can be passed.
LIB_EXPORT void CryptoCommon_DigestUpdate2B(
    PHASH_STATE  state,  // IN: the digest state
    const TPM2B* bIn     // IN: 2B containing the data
)
{
    // Only compute the digest if a pointer to the 2B is provided.
    // In CryptoHash_DigestUpdate(), if size is zero or buffer is NULL, then no change
    // to the digest occurs. This function should not provide a buffer if bIn is
    // not provided.
    // as indicated by the comment above TpmHash_DigestUpdate is tolerant of null, but
    // we don't expect a null pointer here, so simply return but trigger failure
    // mode because this is an unexpected internal programming error.
    pAssert_VOID_OK(bIn != NULL);
    CryptoHash_DigestUpdate(state, bIn->size, bIn->buffer);
    return;
}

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
)
{
    return CryptoHash_HashEnd(state, digest->size, digest->buffer);
}

//*** CryptoCommon_DigestUpdateInt()
// This function is used to include an integer value to a hash stack. The function
// marshals the integer into its canonical form before calling CryptoHash_DigestUpdate().
LIB_EXPORT void CryptoCommon_DigestUpdateInt(
    void*  state,    // IN: the state of hash stack
    UINT32 intSize,  // IN: the size of 'intValue' in bytes
    UINT64 intValue  // IN: integer value to be hashed
)
{
#if LITTLE_ENDIAN_TPM
    intValue = REVERSE_ENDIAN_64(intValue);
#endif
    CryptoHash_DigestUpdate(state, intSize, &((BYTE*)&intValue)[8 - intSize]);
}

//** HMAC Functions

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
)
{
    return CryptoHash_HmacStart(hmacState, hashAlg, key->size, key->buffer);
}

//*** CryptoCommon_HmacEnd2B()
//   This function is the same as CryptoHash_HmacEnd() but the HMAC result
//   is returned in a TPM2B which is the most common use.
//  Return Type: UINT16
//      >=0     the number of bytes placed in 'digest'
LIB_EXPORT UINT16 CryptoCommon_HmacEnd2B(
    PHMAC_STATE hmacState,  // IN: the state of HMAC stack
    P2B         digest      // OUT: HMAC
)
{
    return CryptoHash_HmacEnd(hmacState, digest->size, digest->buffer);
}
