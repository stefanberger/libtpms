// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyCpHash  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCPHASH_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCPHASH_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPM2B_DIGEST   cpHashA;
} PolicyCpHash_In;

typedef struct
{
} PolicyCpHash_Out;

// Response code modifiers
#    define RC_PolicyCpHash_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyCpHash_cpHashA       (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyCpHash(PolicyCpHash_In* in, PolicyCpHash_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCPHASH_FP_H_
#endif    // CC_PolicyCpHash
