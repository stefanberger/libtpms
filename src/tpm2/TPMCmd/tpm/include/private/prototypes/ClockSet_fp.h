// SPDX-License-Identifier: BSD-2-Clause


#if CC_ClockSet  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLOCKSET_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLOCKSET_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PROVISION auth;
    UINT64            newTime;
} ClockSet_In;

typedef struct
{
} ClockSet_Out;

// Response code modifiers
#    define RC_ClockSet_auth    (TPM_RC_H + TPM_RC_1)
#    define RC_ClockSet_newTime (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_ClockSet(ClockSet_In* in, ClockSet_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLOCKSET_FP_H_
#endif    // CC_ClockSet
