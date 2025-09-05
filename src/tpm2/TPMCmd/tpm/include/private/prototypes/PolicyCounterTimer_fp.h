// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyCounterTimer  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCOUNTERTIMER_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCOUNTERTIMER_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPM2B_OPERAND  operandB;
    UINT16         offset;
    TPM_EO         operation;
} PolicyCounterTimer_In;

typedef struct
{
} PolicyCounterTimer_Out;

// Response code modifiers
#    define RC_PolicyCounterTimer_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyCounterTimer_operandB      (TPM_RC_P + TPM_RC_1)
#    define RC_PolicyCounterTimer_offset        (TPM_RC_P + TPM_RC_2)
#    define RC_PolicyCounterTimer_operation     (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_PolicyCounterTimer(PolicyCounterTimer_In* in, PolicyCounterTimer_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYCOUNTERTIMER_FP_H_
#endif    // CC_PolicyCounterTimer
