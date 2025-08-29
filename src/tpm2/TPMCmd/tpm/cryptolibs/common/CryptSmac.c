// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
//
// This file contains the implementation of the message authentication codes based
// on a symmetric block cipher. These functions only use the single block
// encryption functions of the selected symmetric cryptographic library.

//** Includes, Defines, and Typedefs
#define _CRYPT_HASH_C_
#include "Tpm.h"
#include "private/CryptCmac_fp.h"

#if 0 /* libtpms added */
#if SMAC_IMPLEMENTED

//*** TpmHash_MacEnd2B()
// Dispatch to the MAC end function using a 2B.
UINT16
TpmHash_MacEnd2B(HMAC_STATE* state, TPM2B* data)
{
    return CryptoHash_MacEnd(state, data->size, data->buffer);
}
#endif  // SMAC_IMPLEMENTED
#endif /* libtpms added */
