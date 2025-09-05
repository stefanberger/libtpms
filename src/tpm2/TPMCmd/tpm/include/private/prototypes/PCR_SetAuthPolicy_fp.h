// SPDX-License-Identifier: BSD-2-Clause


#if CC_PCR_SetAuthPolicy  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_SETAUTHPOLICY_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_SETAUTHPOLICY_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PLATFORM authHandle;
    TPM2B_DIGEST     authPolicy;
    TPMI_ALG_HASH    hashAlg;
    TPMI_DH_PCR      pcrNum;
} PCR_SetAuthPolicy_In;

typedef struct
{
} PCR_SetAuthPolicy_Out;

// Response code modifiers
#    define RC_PCR_SetAuthPolicy_authHandle (TPM_RC_H + TPM_RC_1)
#    define RC_PCR_SetAuthPolicy_authPolicy (TPM_RC_P + TPM_RC_1)
#    define RC_PCR_SetAuthPolicy_hashAlg    (TPM_RC_P + TPM_RC_2)
#    define RC_PCR_SetAuthPolicy_pcrNum     (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_PCR_SetAuthPolicy(PCR_SetAuthPolicy_In* in, PCR_SetAuthPolicy_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_PCR_SETAUTHPOLICY_FP_H_
#endif    // CC_PCR_SetAuthPolicy
