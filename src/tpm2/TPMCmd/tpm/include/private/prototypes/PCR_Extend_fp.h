// SPDX-License-Identifier: BSD-2-Clause


#if CC_PCR_Extend  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_EXTEND_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_EXTEND_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_PCR        pcrHandle;
    TPML_DIGEST_VALUES digests;
} PCR_Extend_In;

typedef struct
{
} PCR_Extend_Out;

// Response code modifiers
#    define RC_PCR_Extend_pcrHandle (TPM_RC_H + TPM_RC_1)
#    define RC_PCR_Extend_digests   (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PCR_Extend(PCR_Extend_In* in, PCR_Extend_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_EXTEND_FP_H_
#endif    // CC_PCR_Extend
