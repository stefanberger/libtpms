// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyPCR  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPCR_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPCR_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY     policySession;
    TPM2B_DIGEST       pcrDigest;
    TPML_PCR_SELECTION pcrs;
} PolicyPCR_In;

typedef struct
{
} PolicyPCR_Out;

// Response code modifiers
#    define RC_PolicyPCR_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyPCR_pcrDigest     (TPM_RC_P + TPM_RC_1)
#    define RC_PolicyPCR_pcrs          (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_PolicyPCR(PolicyPCR_In* in, PolicyPCR_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPCR_FP_H_
#endif    // CC_PolicyPCR
