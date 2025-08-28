// SPDX-License-Identifier: BSD-2-Clause

// This is the interface expected of the Hash Crypto Library.

#ifndef _CRYPTOLIBS_HASH_INTERFACE_H_
#define _CRYPTOLIBS_HASH_INTERFACE_H_

#include "OIDs.h"

// Types relied upon by this interface are expected to be defined in an
// crypto-implementation-specific header file called "${HASH_LIB}/HashTypes.h"
#ifndef HASH_LIB
#  error HASH_LIB required
#endif
//#include LIB_INCLUDE(HASH_LIB, HashTypes.h)
#include "Ossl/HashTypes.h"

//
// Library initialization
//

//*** CryptoHash_LibInit()
// This function is called by _TPM_Init do perform the initialization operations for
// the library.
LIB_EXPORT BOOL CryptoHash_LibInit(void);

//*** CryptoHash_LibStartup()
// This function is called by TPM2_Startup(). It checks that the size of the
// HashDefArray is consistent with the HASH_COUNT.
LIB_EXPORT BOOL CryptoHash_LibStartup(void);

//*** CryptoHash_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoHash_LibSimulationEnd(void);

//
// Metadata about hash algorithms
//

//*** CryptoHash_GetHashDef()
// This function accesses the hash descriptor associated with a hash a
// algorithm. The function returns a pointer to a 'null' descriptor if hashAlg is
// TPM_ALG_NULL or not a defined algorithm.
PHASH_DEF
CryptoHash_GetHashDef(TPM_ALG_ID hashAlg);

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

//
// Hash object import/export
//

//*** CryptoHash_ImportState()
// This function is used to import the hash state. This function
// would be called to import a hash state when the context of a sequence object
// was being loaded.
void CryptoHash_ImportState(
    PHASH_STATE internalFmt,         // OUT: the hash state formatted for use by
                                     //     the library
    PCEXPORT_HASH_STATE externalFmt  // IN: the exported hash state
);

//*** CryptoHash_ExportState()
// This function is used to export a hash or HMAC hash state. This function
// would be called when preparing to context save a sequence object.
void CryptoHash_ExportState(
    PCHASH_STATE internalFmt,       // IN: the hash state formatted for use by
                                    //     library
    PEXPORT_HASH_STATE externalFmt  // OUT: the exported hash state
);

//
// Hash, MAC object usage
//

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

//*** CryptoHash_HashEnd()
// Complete a hash or HMAC computation. This function will place the smaller of
// 'digestSize' or the size of the digest in 'dOut'. The number of bytes in the
// placed in the buffer is returned. If there is a failure, the returned value
// is <= 0.
//  Return Type: UINT16
//       0      no data returned
//      > 0     the number of bytes in the digest or dOutSize, whichever is smaller
LIB_EXPORT UINT16 CryptoHash_HashEnd(
    PHASH_STATE hashState,  // IN: the state of hash stack
    UINT32      dOutSize,   // IN: size of digest buffer
    BYTE*       dOut        // OUT: hash digest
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
LIB_EXPORT UINT16 CryptoHash_HmacStart(
    PHMAC_STATE state,    // IN/OUT: the state buffer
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
LIB_EXPORT UINT16 CryptoHash_HmacEnd(PHMAC_STATE state,  // IN: the hash state buffer
                                     UINT32 dOutSize,    // IN: size of digest buffer
                                     BYTE*  dOut         // OUT: hash digest
);

#if SMAC_IMPLEMENTED
							// libtpms added begin
//*** CryptSmacStart()
// Function to start an SMAC.
UINT16
CryptSmacStart(HASH_STATE*        state,
               TPMU_PUBLIC_PARMS* keyParameters,
               TPM_ALG_ID         macAlg,  // IN: the type of MAC
               TPM2B*             key);			// libtpms added end

//*** CryptoHash_MacStart()
// Function to start either an HMAC or an SMAC. Cannot reuse the TpmHash_HmacStart
// function because of the difference in number of parameters.
UINT16
CryptoHash_MacStart(HMAC_STATE*        state,
                    TPMU_PUBLIC_PARMS* keyParameters,
                    TPM_ALG_ID         macAlg,  // IN: the type of MAC
                    TPM2B*             key);

//*** CryptoHash_MacEnd()
// Dispatch to the MAC end function using a size and buffer pointer.
UINT16
CryptoHash_MacEnd(HMAC_STATE* state, UINT32 size, BYTE* buffer);

#endif  // SMAC_IMPLEMENTED

// TODO: This function should not take a PHASH_STATE since its type is
// context-dependent. Consider a void* parameter instead.

//*** CryptoHash_DigestUpdate()
// Add data to a hash, HMAC, or SMAC stack.
//
void CryptoHash_DigestUpdate(
    PHASH_STATE hashState,  // IN: the hash context information
    UINT32      dataSize,   // IN: the size of data to be added
    const BYTE* data        // IN: data to be hashed
);

#endif  // __CRYPTOLIBS_HASH_INTERFACE_H_
