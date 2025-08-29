// SPDX-License-Identifier: BSD-2-Clause

// This header file is used to select the library code that gets included in the
// TPM build.

#ifndef _LIB_SUPPORT_FUNCTIONS_H_
#define _LIB_SUPPORT_FUNCTIONS_H_

#ifndef RSA_LIB
#  error RSA_LIB required
#endif
#ifndef ECC_LIB
#  error ECC_LIB required
#endif
#ifndef SYM_LIB
#  error SYM_LIB required
#endif
#ifndef HASH_LIB
#  error HASH_LIB required
#endif
#ifndef RAND_LIB
#  error RAND_LIB required
#endif
#ifndef KDF_LIB
#  error KDF_LIB required
#endif
// RSA & ECC have function customizations
#include LIB_INCLUDE(RSA_LIB, RsaFunctions.h)
#include LIB_INCLUDE(ECC_LIB, EccFunctions.h)


#endif  // _LIB_SUPPORT_FUNCTIONS_H_
