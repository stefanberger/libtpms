// SPDX-License-Identifier: BSD-2-Clause


#if CC_ClockRateAdjust  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLOCKRATEADJUST_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLOCKRATEADJUST_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PROVISION auth;
    TPM_CLOCK_ADJUST  rateAdjust;
} ClockRateAdjust_In;

typedef struct
{
} ClockRateAdjust_Out;

// Response code modifiers
#    define RC_ClockRateAdjust_auth       (TPM_RC_H + TPM_RC_1)
#    define RC_ClockRateAdjust_rateAdjust (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_ClockRateAdjust(ClockRateAdjust_In* in, ClockRateAdjust_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_CLOCKRATEADJUST_FP_H_
#endif    // CC_ClockRateAdjust
