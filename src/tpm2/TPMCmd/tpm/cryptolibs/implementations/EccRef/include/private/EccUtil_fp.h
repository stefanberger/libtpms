// SPDX-License-Identifier: BSD-2-Clause

#ifndef _ECCUTIL_FP_H_
#define _ECCUTIL_FP_H_

#if ALG_ECC && ALG_ECDSA
//*** TpmEcc_AdjustEcdsaDigest()
// Function to adjust the digest so that it is no larger than the order of the
// curve. This is used for ECDSA sign and verification.
Crypt_Int* TpmEcc_AdjustEcdsaDigest(
    Crypt_Int*          bnD,     // OUT: the adjusted digest
    const TPM2B_DIGEST* digest,  // IN: digest to adjust
    const Crypt_Int*    max      // IN: value that indicates the maximum
                                 //     number of bits in the results
);
#endif  // ALG_ECC && ALG_ECDSA

#endif  // _ECCUTIL_FP_H_
