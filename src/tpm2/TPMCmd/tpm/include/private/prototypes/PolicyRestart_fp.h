// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyRestart  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYRESTART_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYRESTART_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY sessionHandle;
} PolicyRestart_In;

typedef struct
{
} PolicyRestart_Out;

// Response code modifiers
#    define RC_PolicyRestart_sessionHandle (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyRestart(PolicyRestart_In* in, PolicyRestart_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYRESTART_FP_H_
#endif    // CC_PolicyRestart
