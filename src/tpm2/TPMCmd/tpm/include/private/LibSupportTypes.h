// SPDX-License-Identifier: BSD-2-Clause

// This header file is used to select the library code that gets included in the
// TPM build.

#ifndef _LIB_SUPPORT_TYPES_H_
#define _LIB_SUPPORT_TYPES_H_
// TODO_RENAME_INC_FOLDER: public refers to the TPM_CoreLib public headers
#include "tpm_radix.h"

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

#endif  // _LIB_SUPPORT_TYPES_H_
