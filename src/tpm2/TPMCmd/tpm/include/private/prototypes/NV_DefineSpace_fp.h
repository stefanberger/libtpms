// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_DefineSpace  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_DEFINESPACE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_DEFINESPACE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PROVISION authHandle;
    TPM2B_AUTH        auth;
    TPM2B_NV_PUBLIC   publicInfo;
} NV_DefineSpace_In;

typedef struct
{
} NV_DefineSpace_Out;

// Response code modifiers
#    define RC_NV_DefineSpace_authHandle (TPM_RC_H + TPM_RC_1)
#    define RC_NV_DefineSpace_auth       (TPM_RC_P + TPM_RC_1)
#    define RC_NV_DefineSpace_publicInfo (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_NV_DefineSpace(NV_DefineSpace_In* in, NV_DefineSpace_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_DEFINESPACE_FP_H_
#endif    // CC_NV_DefineSpace
