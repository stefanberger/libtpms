// SPDX-License-Identifier: BSD-2-Clause


#if CC_GetTime  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_GETTIME_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_GETTIME_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_ENDORSEMENT privacyAdminHandle;
    TPMI_DH_OBJECT      signHandle;
    TPM2B_DATA          qualifyingData;
    TPMT_SIG_SCHEME     inScheme;
} GetTime_In;

typedef struct
{
    TPM2B_ATTEST   timeInfo;
    TPMT_SIGNATURE signature;
} GetTime_Out;

// Response code modifiers
#    define RC_GetTime_privacyAdminHandle (TPM_RC_H + TPM_RC_1)
#    define RC_GetTime_signHandle         (TPM_RC_H + TPM_RC_2)
#    define RC_GetTime_qualifyingData     (TPM_RC_P + TPM_RC_1)
#    define RC_GetTime_inScheme           (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_GetTime(GetTime_In* in, GetTime_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_GETTIME_FP_H_
#endif    // CC_GetTime
