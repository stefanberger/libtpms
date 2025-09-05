// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyPassword  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPASSWORD_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPASSWORD_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
} PolicyPassword_In;

typedef struct
{
} PolicyPassword_Out;

// Response code modifiers
#    define RC_PolicyPassword_policySession (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyPassword(PolicyPassword_In* in, PolicyPassword_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPASSWORD_FP_H_
#endif    // CC_PolicyPassword
