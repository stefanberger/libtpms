// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_Increment  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_INCREMENT_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_INCREMENT_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_NV_AUTH  authHandle;
    TPMI_RH_NV_INDEX nvIndex;
} NV_Increment_In;

typedef struct
{
} NV_Increment_Out;

// Response code modifiers
#    define RC_NV_Increment_authHandle (TPM_RC_H + TPM_RC_1)
#    define RC_NV_Increment_nvIndex    (TPM_RC_H + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_NV_Increment(NV_Increment_In* in, NV_Increment_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_INCREMENT_FP_H_
#endif    // CC_NV_Increment
