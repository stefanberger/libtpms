// SPDX-License-Identifier: BSD-2-Clause

// This header file is used to select the library code that gets included in the
// TPM build.

#ifndef _LIB_SUPPORT_TYPES_H_
#define _LIB_SUPPORT_TYPES_H_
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

// RSA & ECC use TPM Types, directly so, don't need Types includes
// #include LIB_INCLUDE(TpmTo, RSA_LIB, RsaTypes)
// #include LIB_INCLUDE(TpmTo, ECC_LIB, EccTypes)

// Sym & Hash have not needed to add function thunks yet, so include them
// here, only in LibSupportTypes, and don't include the Types suffix.
#include LIB_INCLUDE(TpmTo, SYM_LIB, Sym)
#include LIB_INCLUDE(TpmTo, HASH_LIB, Hash)

#endif  // _LIB_SUPPORT_TYPES_H_