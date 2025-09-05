// SPDX-License-Identifier: BSD-2-Clause


#if CC_ACT_SetTimeout  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_ACT_SETTIMEOUT_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_ACT_SETTIMEOUT_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_ACT actHandle;
    UINT32      startTimeout;
} ACT_SetTimeout_In;

typedef struct
{
} ACT_SetTimeout_Out;

// Response code modifiers
#    define RC_ACT_SetTimeout_actHandle    (TPM_RC_H + TPM_RC_1)
#    define RC_ACT_SetTimeout_startTimeout (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_ACT_SetTimeout(ACT_SetTimeout_In* in, ACT_SetTimeout_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_ACT_SETTIMEOUT_FP_H_
#endif    // CC_ACT_SetTimeout
