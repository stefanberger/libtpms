// SPDX-License-Identifier: BSD-2-Clause

// This is the interface expected of the Symmetric Crypto Library.

#ifndef _CRYPTOLIBS_SYM_INTERFACE_H_
#define _CRYPTOLIBS_SYM_INTERFACE_H_

// Types relied upon by this interface are expected to be defined in an
// crypto-implementation-specific header file called "${SYM_LIB}/SymTypes.h"
#ifndef SYM_LIB
#  error SYM_LIB required
#endif
//#include LIB_INCLUDE(SYM_LIB, SymTypes.h)

//
// Library initialization
//

//*** CryptoSym_LibInit()
// This function is called to do _TPM_Init processing
LIB_EXPORT BOOL CryptoSym_LibInit(void);

//*** CryptoSym_LibStartup()
// This function is called to do TPM2_Startup() processing
LIB_EXPORT BOOL CryptoSym_LibStartup(void);

//*** CryptoSym_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoSym_LibSimulationEnd(void);

//
// Information about individual ciphers
//

//*** CryptoSym_GetBlockSize()
// This function returns the block size of the algorithm. The table of bit sizes has
// an entry for each allowed key size. The entry for a key size is 0 if the TPM does
// not implement that key size. The key size table is delimited with a negative number
// (-1). After the delimiter is a list of block sizes with each entry corresponding
// to the key bit size. For most symmetric algorithms, the block size is the same
// regardless of the key size but this arrangement allows them to be different.
//  Return Type: INT16
//   <= 0     cipher not supported
//   > 0      the cipher block size in bytes
//
// TODO: The block size of symmetric algorithms doesn't depend on the implementation.
// This should be rewritten and moved into CryptoCommon in the future.
LIB_EXPORT INT16 CryptoSym_GetBlockSize(
    TPM_ALG_ID symmetricAlg,  // IN: the symmetric algorithm
    UINT16     keySizeInBits  // IN: the key size
);

//
// Key usage
//

//*** CryptoSym_Decrypt()
// This function performs symmetric decryption based on the mode.
//  Return Type: TPM_RC
//      TPM_RC_FAILURE      A fatal error
//      TPM_RCS_SIZE        'dSize' is not a multiple of the block size for an
//                          algorithm that requires it
LIB_EXPORT TPM_RC CryptoSym_Decrypt(
    BYTE*       dOut,           // OUT: decrypted data
    TPM_ALG_ID  algorithm,      // IN: the symmetric algorithm
    UINT16      keySizeInBits,  // IN: key size in bits
    const BYTE* key,            // IN: key buffer. The size of this buffer
                                //     in bytes is (keySizeInBits + 7) / 8
    TPM2B_IV*  ivInOut,         // IN/OUT: IV for decryption.
    TPM_ALG_ID mode,            // IN: Mode to use
    INT32      dSize,           // IN: data size (may need to be a
                                //     multiple of the blockSize)
    const BYTE* dIn             // IN: data buffer
);

//** Symmetric Encryption
// This function performs symmetric encryption based on the mode.
//  Return Type: TPM_RC
//      TPM_RC_SIZE         'dSize' is not a multiple of the block size for an
//                          algorithm that requires it
//      TPM_RC_FAILURE      Fatal error
LIB_EXPORT TPM_RC CryptoSym_Encrypt(
    BYTE*       dOut,           // OUT:
    TPM_ALG_ID  algorithm,      // IN: the symmetric algorithm
    UINT16      keySizeInBits,  // IN: key size in bits
    const BYTE* key,            // IN: key buffer. The size of this buffer
                                //     in bytes is (keySizeInBits + 7) / 8
    TPM2B_IV*  ivInOut,         // IN/OUT: IV for decryption.
    TPM_ALG_ID mode,            // IN: Mode to use
    INT32      dSize,           // IN: data size (may need to be a
                                //     multiple of the blockSize)
    const BYTE* dIn             // IN: data buffer
);

//*** CryptoSym_KeyValidate()
// Validate that a provided symmetric key meets the requirements of the TPM
//  Return Type: TPM_RC
//      TPM_RC_KEY_SIZE         Key size specifiers do not match
//      TPM_RC_KEY              Key is not allowed
TPM_RC
CryptoSym_KeyValidate(TPMT_SYM_DEF_OBJECT* symDef, TPM2B_SYM_KEY* key);

#endif  // __CRYPTOLIBS_SYM_INTERFACE_H_
