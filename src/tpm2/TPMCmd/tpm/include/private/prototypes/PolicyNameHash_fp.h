// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyNameHash  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYNAMEHASH_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYNAMEHASH_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPM2B_DIGEST   nameHash;
} PolicyNameHash_In;

typedef struct
{
} PolicyNameHash_Out;

// Response code modifiers
#    define RC_PolicyNameHash_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyNameHash_nameHash      (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyNameHash(PolicyNameHash_In* in, PolicyNameHash_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYNAMEHASH_FP_H_
#endif    // CC_PolicyNameHash
