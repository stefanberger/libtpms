// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_ReadPublic  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_READPUBLIC_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_READPUBLIC_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_NV_INDEX nvIndex;
} NV_ReadPublic_In;

typedef struct
{
    TPM2B_NV_PUBLIC nvPublic;
    TPM2B_NAME      nvName;
} NV_ReadPublic_Out;

// Response code modifiers
#    define RC_NV_ReadPublic_nvIndex (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_NV_ReadPublic(NV_ReadPublic_In* in, NV_ReadPublic_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_READPUBLIC_FP_H_
#endif    // CC_NV_ReadPublic
