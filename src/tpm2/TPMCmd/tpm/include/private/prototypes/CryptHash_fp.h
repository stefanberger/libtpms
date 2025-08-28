// SPDX-License-Identifier: BSD-2-Clause

/*(Auto-generated)
 *  Created by TpmPrototypes; Version 3.0 July 18, 2017
 *  Date: Feb 28, 2020  Time: 03:04:48PM
 */

#ifndef _CRYPT_HASH_FP_H_
#define _CRYPT_HASH_FP_H_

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

//** Mask and Key Generation Functions
#endif  // _CRYPT_HASH_FP_H_
