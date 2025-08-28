// SPDX-License-Identifier: BSD-2-Clause

/*(Auto-generated)
 *  Created by TpmPrototypes; Version 3.0 July 18, 2017
 *  Date: Feb 28, 2020  Time: 03:04:48PM
 */

#ifndef _CRYPT_HASH_FP_H_
#define _CRYPT_HASH_FP_H_

//*** CryptHashInit()
// This function is called by _TPM_Init do perform the initialization operations for
// the library.
BOOL CryptHashInit(void);

//*** CryptHashStartup()
// This function is called by TPM2_Startup(). It checks that the size of the
// HashDefArray is consistent with the HASH_COUNT.
BOOL CryptHashStartup(void);

//*** CryptoHash_GetHashDef()
// This function accesses the hash descriptor associated with a hash a
// algorithm. The function returns a pointer to a 'null' descriptor if hashAlg is
// TPM_ALG_NULL or not a defined algorithm.
PHASH_DEF
CryptoHash_GetHashDef(TPM_ALG_ID hashAlg);

//*** CryptoHash_IsValidAlg()
// This function tests to see if an algorithm ID is a valid hash algorithm. If
// flag is true, then TPM_ALG_NULL is a valid hash.
//  Return Type: BOOL
//      TRUE(1)         hashAlg is a valid, implemented hash on this TPM
//      FALSE(0)        hashAlg is not valid for this TPM
BOOL CryptoHash_IsValidAlg(
    TPM_ALG_ID hashAlg,        // IN: the algorithm to check
    BOOL       isAlgNullValid  // IN: TRUE if TPM_ALG_NULL is to be treated
                               //     as a valid hash
);

//*** CryptoHash_GetAlgByIndex()
// This function is used to iterate through the hashes. TPM_ALG_NULL
// is returned for all indexes that are not valid hashes.
// If the TPM implements 3 hashes, then an 'index' value of 0 will
// return the first implemented hash and an 'index' of 2 will return the
// last. All other index values will return TPM_ALG_NULL.
//
//  Return Type: TPM_ALG_ID
// TPM_ALG_xxx         a hash algorithm
// TPM_ALG_NULL        this can be used as a stop value
LIB_EXPORT TPM_ALG_ID CryptoHash_GetAlgByIndex(UINT32 index  // IN: the index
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

//*** CryptoCommon_HashGetOid()
// This function returns a pointer to DER=encoded OID for a hash algorithm. All OIDs
// are full OID values including the Tag (0x06) and length byte.
LIB_EXPORT const BYTE* CryptoCommon_HashGetOid(TPM_ALG_ID hashAlg);

//***  CryptHashGetContextAlg()
// This function returns the hash algorithm associated with a hash context.
TPM_ALG_ID
CryptHashGetContextAlg(PHASH_STATE state  // IN: the context to check
);

//*** CryptHashCopyState
// This function is used to clone a HASH_STATE.
LIB_EXPORT void CryptHashCopyState(HASH_STATE* out,  // OUT: destination of the state
                                   const HASH_STATE* in  // IN: source of the state
);

//*** CryptoHash_ExportState()
// This function is used to export a hash or HMAC hash state. This function
// would be called when preparing to context save a sequence object.
void CryptoHash_ExportState(
    PCHASH_STATE internalFmt,       // IN: the hash state formatted for use by
                                    //     library
    PEXPORT_HASH_STATE externalFmt  // OUT: the exported hash state
);

//*** CryptoHash_ImportState()
// This function is used to import the hash state. This function
// would be called to import a hash state when the context of a sequence object
// was being loaded.
void CryptoHash_ImportState(
    PHASH_STATE internalFmt,         // OUT: the hash state formatted for use by
                                     //     the library
    PCEXPORT_HASH_STATE externalFmt  // IN: the exported hash state
);

//*** CryptoHash_HashStart()
// Functions starts a hash stack
// Start a hash stack and returns the digest size. As a side effect, the
// value of 'stateSize' in hashState is updated to indicate the number of bytes
// of state that were saved. This function calls GetHashServer() and that function
// will put the TPM into failure mode if the hash algorithm is not supported.
//
// This function does not use the sequence parameter. If it is necessary to import
// or export context, this will start the sequence in a local state
// and export the state to the input buffer. Will need to add a flag to the state
// structure to indicate that it needs to be imported before it can be used.
// (BLEH).
//  Return Type: UINT16
//  0           hash is TPM_ALG_NULL
// >0           digest size
LIB_EXPORT UINT16 CryptoHash_HashStart(
    PHASH_STATE hashState,  // OUT: the running hash state
    TPM_ALG_ID  hashAlg     // IN: hash algorithm
);

//*** CryptoHash_DigestUpdate()
// Add data to a hash or HMAC, SMAC stack.
//
void CryptoHash_DigestUpdate(PHASH_STATE hashState,  // IN: the hash context information
                       UINT32      dataSize,   // IN: the size of data to be added
                       const BYTE* data        // IN: data to be hashed
);

//*** CryptoHash_HashEnd()
// Complete a hash or HMAC computation. This function will place the smaller of
// 'digestSize' or the size of the digest in 'dOut'. The number of bytes in the
// placed in the buffer is returned. If there is a failure, the returned value
// is <= 0.
//  Return Type: UINT16
//       0      no data returned
//      > 0     the number of bytes in the digest or dOutSize, whichever is smaller
LIB_EXPORT UINT16 CryptoHash_HashEnd(PHASH_STATE hashState,  // IN: the state of hash stack
                               UINT32      dOutSize,   // IN: size of digest buffer
                               BYTE*       dOut        // OUT: hash digest
);

//*** CryptoCommon_HashBlock()
// Start a hash, hash a single block, update 'digest' and return the size of
// the results.
//
// The 'digestSize' parameter can be smaller than the digest. If so, only the more
// significant bytes are returned.
//  Return Type: UINT16
//  >= 0        number of bytes placed in 'dOut'
LIB_EXPORT UINT16 CryptoCommon_HashBlock(TPM_ALG_ID  hashAlg,   // IN: The hash algorithm
                                 UINT32      dataSize,  // IN: size of buffer to hash
                                 const BYTE* data,      // IN: the buffer to hash
                                 UINT32 dOutSize,  // IN: size of the digest buffer
                                 BYTE*  dOut       // OUT: digest buffer
);

//*** CryptoCommon_DigestUpdate2B()
// This function updates a digest (hash or HMAC) with a TPM2B.
//
// This function can be used for both HMAC and hash functions so the
// 'digestState' is void so that either state type can be passed.
LIB_EXPORT void CryptoCommon_DigestUpdate2B(PHASH_STATE  state,  // IN: the digest state
                                    const TPM2B* bIn     // IN: 2B containing the data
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

//*** CryptoCommon_DigestUpdateInt()
// This function is used to include an integer value to a hash stack. The function
// marshals the integer into its canonical form before calling CryptoHash_DigestUpdate().
LIB_EXPORT void CryptoCommon_DigestUpdateInt(
    void*  state,    // IN: the state of hash stack
    UINT32 intSize,  // IN: the size of 'intValue' in bytes
    UINT64 intValue  // IN: integer value to be hashed
);

//*** CryptoHash_HmacStart()
// This function is used to start an HMAC using a temp
// hash context. The function does the initialization
// of the hash with the HMAC key XOR iPad and updates the
// HMAC key XOR oPad.
//
// The function returns the number of bytes in a digest produced by 'hashAlg'.
//  Return Type: UINT16
//  >= 0        number of bytes in digest produced by 'hashAlg' (may be zero)
//
LIB_EXPORT UINT16 CryptoHash_HmacStart(PHMAC_STATE state,    // IN/OUT: the state buffer
                                 TPM_ALG_ID  hashAlg,  // IN: the algorithm to use
                                 UINT16      keySize,  // IN: the size of the HMAC key
                                 const BYTE* key       // IN: the HMAC key
);

//*** CryptoHash_HmacEnd()
// This function is called to complete an HMAC. It will finish the current
// digest, and start a new digest. It will then add the oPadKey and the
// completed digest and return the results in dOut. It will not return more
// than dOutSize bytes.
//  Return Type: UINT16
//  >= 0        number of bytes in 'dOut' (may be zero)
LIB_EXPORT UINT16 CryptoHash_HmacEnd(PHMAC_STATE state,     // IN: the hash state buffer
                               UINT32      dOutSize,  // IN: size of digest buffer
                               BYTE*       dOut       // OUT: hash digest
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
//   This function is the same as CryptoHash_HmacEnd() but the HMAC result
//   is returned in a TPM2B which is the most common use.
//  Return Type: UINT16
//      >=0     the number of bytes placed in 'digest'
LIB_EXPORT UINT16 CryptoCommon_HmacEnd2B(
    PHMAC_STATE hmacState,  // IN: the state of HMAC stack
    P2B         digest      // OUT: HMAC
);

//** Mask and Key Generation Functions
#endif  // _CRYPT_HASH_FP_H_
