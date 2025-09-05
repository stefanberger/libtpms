// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyDuplicationSelect  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYDUPLICATIONSELECT_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYDUPLICATIONSELECT_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPM2B_NAME     objectName;
    TPM2B_NAME     newParentName;
    TPMI_YES_NO    includeObject;
} PolicyDuplicationSelect_In;

typedef struct
{
} PolicyDuplicationSelect_Out;

// Response code modifiers
#    define RC_PolicyDuplicationSelect_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyDuplicationSelect_objectName    (TPM_RC_P + TPM_RC_1)
#    define RC_PolicyDuplicationSelect_newParentName (TPM_RC_P + TPM_RC_2)
#    define RC_PolicyDuplicationSelect_includeObject (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_PolicyDuplicationSelect(PolicyDuplicationSelect_In*  in,
                             PolicyDuplicationSelect_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYDUPLICATIONSELECT_FP_H_
#endif    // CC_PolicyDuplicationSelect
