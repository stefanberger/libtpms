// SPDX-License-Identifier: BSD-2-Clause


#if CC_ChangePPS  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_CHANGEPPS_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_CHANGEPPS_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PLATFORM authHandle;
} ChangePPS_In;

typedef struct
{
} ChangePPS_Out;

// Response code modifiers
#    define RC_ChangePPS_authHandle (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_ChangePPS(ChangePPS_In* in, ChangePPS_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_CHANGEPPS_FP_H_
#endif    // CC_ChangePPS
