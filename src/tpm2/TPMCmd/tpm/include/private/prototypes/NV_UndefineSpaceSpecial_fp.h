// SPDX-License-Identifier: BSD-2-Clause


#if CC_NV_UndefineSpaceSpecial  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_UNDEFINESPACESPECIAL_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_UNDEFINESPACESPECIAL_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_NV_DEFINED_INDEX nvIndex;
    TPMI_RH_PLATFORM         platform;
} NV_UndefineSpaceSpecial_In;

typedef struct
{
} NV_UndefineSpaceSpecial_Out;

// Response code modifiers
#    define RC_NV_UndefineSpaceSpecial_nvIndex  (TPM_RC_H + TPM_RC_1)
#    define RC_NV_UndefineSpaceSpecial_platform (TPM_RC_H + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_NV_UndefineSpaceSpecial(NV_UndefineSpaceSpecial_In*  in,
                             NV_UndefineSpaceSpecial_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_NV_UNDEFINESPACESPECIAL_FP_H_
#endif    // CC_NV_UndefineSpaceSpecial
