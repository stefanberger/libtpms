// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyAuthorizeNV  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYAUTHORIZENV_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYAUTHORIZENV_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_NV_AUTH  authHandle;
    TPMI_RH_NV_INDEX nvIndex;
    TPMI_SH_POLICY   policySession;
} PolicyAuthorizeNV_In;

typedef struct
{
} PolicyAuthorizeNV_Out;

// Response code modifiers
#    define RC_PolicyAuthorizeNV_authHandle    (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyAuthorizeNV_nvIndex       (TPM_RC_H + TPM_RC_2)
#    define RC_PolicyAuthorizeNV_policySession (TPM_RC_H + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_PolicyAuthorizeNV(PolicyAuthorizeNV_In* in, PolicyAuthorizeNV_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYAUTHORIZENV_FP_H_
#endif    // CC_PolicyAuthorizeNV
