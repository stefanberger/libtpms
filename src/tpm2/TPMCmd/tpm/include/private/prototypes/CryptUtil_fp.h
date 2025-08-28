// SPDX-License-Identifier: BSD-2-Clause

/*(Auto-generated)
 *  Created by TpmPrototypes; Version 3.0 July 18, 2017
 *  Date: Aug 30, 2019  Time: 02:11:54PM
 */

#ifndef _CRYPT_UTIL_FP_H_
#define _CRYPT_UTIL_FP_H_

//*** ParmDecryptSym()
//  This function performs parameter decryption using symmetric block cipher.
TPM_RC ParmDecryptSym(TPM_ALG_ID symAlg,         // IN: the symmetric algorithm
                      TPM_ALG_ID hash,           // IN: hash algorithm for KDFa
                      UINT16     keySizeInBits,  // IN: the key size in bits
                      TPM2B*     key,            // IN: KDF HMAC key
                      TPM2B*     nonceCaller,    // IN: nonce caller
                      TPM2B*     nonceTpm,       // IN: nonce TPM
                      UINT32     dataSize,       // IN: size of parameter buffer
                      BYTE*      data            // OUT: buffer to be decrypted
);

//*** ParmEncryptSym()
//  This function performs parameter encryption using symmetric block cipher.
TPM_RC ParmEncryptSym(TPM_ALG_ID symAlg,         // IN: symmetric algorithm
                      TPM_ALG_ID hash,           // IN: hash algorithm for KDFa
                      UINT16     keySizeInBits,  // IN: symmetric key size in bits
                      TPM2B*     key,            // IN: KDF HMAC key
                      TPM2B*     nonceCaller,    // IN: nonce caller
                      TPM2B*     nonceTpm,       // IN: nonce TPM
                      UINT32     dataSize,       // IN: size of parameter buffer
                      BYTE*      data            // OUT: buffer to be encrypted
);

//*** CryptXORObfuscation()
// This function implements XOR obfuscation. It should not be called if the
// hash algorithm is not implemented. The only return value from this function
// is TPM_RC_SUCCESS.
TPM_RC CryptXORObfuscation(TPM_ALG_ID hash,      // IN: hash algorithm for KDF
                           TPM2B*     key,       // IN: KDF key
                           TPM2B*     contextU,  // IN: contextU
                           TPM2B*     contextV,  // IN: contextV
                           UINT32     dataSize,  // IN: size of data buffer
                           BYTE*      data       // IN/OUT: data to be XORed in place
);

//****************************************************************************
//** Algorithm-Independent Functions
//****************************************************************************
//*** Introduction
// These functions are used generically when a function of a general type
// (e.g., symmetric encryption) is required.  The functions will modify the
// parameters as required to interface to the indicated algorithms.
//
//*** CryptComputeSymmetricUnique()
// This function computes the unique field in public area for symmetric objects.
void CryptComputeSymmetricUnique(
    TPMT_PUBLIC*    publicArea,  // IN: the object's public area
    TPMT_SENSITIVE* sensitive,   // IN: the associated sensitive area
    TPM2B_DIGEST*   unique       // OUT: unique buffer
);

//*** CryptIsSplitSign()
// This function us used to determine if the signing operation is a split
// signing operation that required a TPM2_Commit().
//
BOOL CryptIsSplitSign(TPM_ALG_ID scheme  // IN: the algorithm selector
);

//*** CryptoCommon_GetTestResult
// This function returns the results of a self-test function.
// Note: the behavior in this function is NOT the correct behavior for a real
// TPM implementation.  An artificial behavior is placed here due to the
// limitation of a software simulation environment.  For the correct behavior,
// consult the part 3 specification for TPM2_GetTestResult().
TPM_RC
CryptoCommon_GetTestResult(TPM2B_MAX_BUFFER* outData  // OUT: test result data
);

#endif  // _CRYPT_UTIL_FP_H_
