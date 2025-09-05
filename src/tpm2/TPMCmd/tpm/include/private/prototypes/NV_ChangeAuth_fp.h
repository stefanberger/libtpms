// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_ChangeAuth  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_CHANGEAUTH_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_CHANGEAUTH_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_NV_INDEX nvIndex;
    TPM2B_AUTH       newAuth;
} NV_ChangeAuth_In;

typedef struct
{
} NV_ChangeAuth_Out;

// Response code modifiers
#    define RC_NV_ChangeAuth_nvIndex (TPM_RC_H + TPM_RC_1)
#    define RC_NV_ChangeAuth_newAuth (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_NV_ChangeAuth(NV_ChangeAuth_In* in, NV_ChangeAuth_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_CHANGEAUTH_FP_H_
#endif    // CC_NV_ChangeAuth
