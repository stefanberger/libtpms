// SPDX-License-Identifier: BSD-2-Clause

// This header file is used to select the library code that gets included in the
// TPM build.

#ifndef _LIB_SUPPORT_FUNCTIONS_H_
#define _LIB_SUPPORT_FUNCTIONS_H_
// TODO_RENAME_INC_FOLDER: public refers to the TPM_CoreLib public headers
#include <tpm_public/tpm_radix.h>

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

// RSA & ECC have function customizations
#include LIB_INCLUDE(TpmTo, RSA_LIB, RsaFunctions)
#include LIB_INCLUDE(TpmTo, ECC_LIB, EccFunctions)

// Sym & Hash don't currently need function customizations
// and are included through LibSupportTypes.h
//#include LIB_INCLUDE(TpmTo, SYM_LIB, SymFunctions)
//#include LIB_INCLUDE(TpmTo, HASH_LIB, HashFunctions)

#endif  // _LIB_SUPPORT_FUNCTIONS_H_
