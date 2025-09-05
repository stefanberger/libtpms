// SPDX-License-Identifier: BSD-2-Clause


#if CC_ZGen_2Phase  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_ZGEN_2PHASE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_ZGEN_2PHASE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT        keyA;
    TPM2B_ECC_POINT       inQsB;
    TPM2B_ECC_POINT       inQeB;
    TPMI_ECC_KEY_EXCHANGE inScheme;
    UINT16                counter;
} ZGen_2Phase_In;

typedef struct
{
    TPM2B_ECC_POINT outZ1;
    TPM2B_ECC_POINT outZ2;
} ZGen_2Phase_Out;

// Response code modifiers
#    define RC_ZGen_2Phase_keyA     (TPM_RC_H + TPM_RC_1)
#    define RC_ZGen_2Phase_inQsB    (TPM_RC_P + TPM_RC_1)
#    define RC_ZGen_2Phase_inQeB    (TPM_RC_P + TPM_RC_2)
#    define RC_ZGen_2Phase_inScheme (TPM_RC_P + TPM_RC_3)
#    define RC_ZGen_2Phase_counter  (TPM_RC_P + TPM_RC_4)

// Function prototype
TPM_RC
TPM2_ZGen_2Phase(ZGen_2Phase_In* in, ZGen_2Phase_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_ZGEN_2PHASE_FP_H_
#endif    // CC_ZGen_2Phase
