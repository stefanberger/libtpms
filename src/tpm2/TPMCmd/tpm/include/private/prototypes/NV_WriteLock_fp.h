// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_WriteLock  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_WRITELOCK_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_WRITELOCK_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_NV_AUTH  authHandle;
    TPMI_RH_NV_INDEX nvIndex;
} NV_WriteLock_In;

typedef struct
{
} NV_WriteLock_Out;

// Response code modifiers
#    define RC_NV_WriteLock_authHandle (TPM_RC_H + TPM_RC_1)
#    define RC_NV_WriteLock_nvIndex    (TPM_RC_H + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_NV_WriteLock(NV_WriteLock_In* in, NV_WriteLock_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_WRITELOCK_FP_H_
#endif    // CC_NV_WriteLock
