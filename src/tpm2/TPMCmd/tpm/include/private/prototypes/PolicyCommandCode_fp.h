// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyCommandCode  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCOMMANDCODE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCOMMANDCODE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPM_CC         code;
} PolicyCommandCode_In;

typedef struct
{
} PolicyCommandCode_Out;

// Response code modifiers
#    define RC_PolicyCommandCode_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyCommandCode_code          (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyCommandCode(PolicyCommandCode_In* in, PolicyCommandCode_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCOMMANDCODE_FP_H_
#endif    // CC_PolicyCommandCode
