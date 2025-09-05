// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyNvWritten  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYNVWRITTEN_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYNVWRITTEN_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
    TPMI_YES_NO    writtenSet;
} PolicyNvWritten_In;

typedef struct
{
} PolicyNvWritten_Out;

// Response code modifiers
#    define RC_PolicyNvWritten_policySession (TPM_RC_H + TPM_RC_1)
#    define RC_PolicyNvWritten_writtenSet    (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyNvWritten(PolicyNvWritten_In* in, PolicyNvWritten_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYNVWRITTEN_FP_H_
#endif    // CC_PolicyNvWritten
