// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyLocality  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYLOCALITY_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYLOCALITY_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPMA_LOCALITY  locality;
} PolicyLocality_In;

typedef struct
{
} PolicyLocality_Out;

// Response code modifiers
#    define RC_PolicyLocality_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyLocality_locality      (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyLocality(PolicyLocality_In* in, PolicyLocality_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYLOCALITY_FP_H_
#endif    // CC_PolicyLocality
