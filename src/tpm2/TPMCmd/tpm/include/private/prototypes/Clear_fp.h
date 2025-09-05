// SPDX-License-Identifier: BSD-2-Clause


#if CC_Clear  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLEAR_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLEAR_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_CLEAR authHandle;
} Clear_In;

typedef struct
{
} Clear_Out;

// Response code modifiers
#    define RC_Clear_authHandle (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_Clear(Clear_In* in, Clear_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLEAR_FP_H_
#endif    // CC_Clear
