// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyAuthValue  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYAUTHVALUE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYAUTHVALUE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
} PolicyAuthValue_In;

typedef struct
{
} PolicyAuthValue_Out;

// Response code modifiers
#    define RC_PolicyAuthValue_policySession (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyAuthValue(PolicyAuthValue_In* in, PolicyAuthValue_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYAUTHVALUE_FP_H_
#endif    // CC_PolicyAuthValue
