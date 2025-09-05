// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_GlobalWriteLock  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_GLOBALWRITELOCK_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_GLOBALWRITELOCK_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PROVISION authHandle;
} NV_GlobalWriteLock_In;

typedef struct
{
} NV_GlobalWriteLock_Out;

// Response code modifiers
#    define RC_NV_GlobalWriteLock_authHandle (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_NV_GlobalWriteLock(NV_GlobalWriteLock_In* in, NV_GlobalWriteLock_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_GLOBALWRITELOCK_FP_H_
#endif    // CC_NV_GlobalWriteLock
