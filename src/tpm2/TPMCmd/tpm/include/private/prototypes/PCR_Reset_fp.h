// SPDX-License-Identifier: BSD-2-Clause


#if CC_PCR_Reset  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_RESET_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_RESET_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_PCR pcrHandle;
} PCR_Reset_In;

typedef struct
{
} PCR_Reset_Out;

// Response code modifiers
#    define RC_PCR_Reset_pcrHandle (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PCR_Reset(PCR_Reset_In* in, PCR_Reset_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_RESET_FP_H_
#endif    // CC_PCR_Reset
