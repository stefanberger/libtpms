// SPDX-License-Identifier: BSD-2-Clause


#if CC_HierarchyChangeAuth  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_HIERARCHYCHANGEAUTH_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_HIERARCHYCHANGEAUTH_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_HIERARCHY_AUTH authHandle;
    TPM2B_AUTH             newAuth;
} HierarchyChangeAuth_In;

typedef struct
{
} HierarchyChangeAuth_Out;

// Response code modifiers
#    define RC_HierarchyChangeAuth_authHandle (TPM_RC_H + TPM_RC_1)
#    define RC_HierarchyChangeAuth_newAuth    (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_HierarchyChangeAuth(HierarchyChangeAuth_In* in, HierarchyChangeAuth_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_HIERARCHYCHANGEAUTH_FP_H_
#endif    // CC_HierarchyChangeAuth
