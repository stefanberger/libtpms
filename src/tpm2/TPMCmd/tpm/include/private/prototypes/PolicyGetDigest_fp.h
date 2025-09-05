// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyGetDigest  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYGETDIGEST_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYGETDIGEST_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
} PolicyGetDigest_In;

typedef struct
{
    TPM2B_DIGEST policyDigest;
} PolicyGetDigest_Out;

// Response code modifiers
#    define RC_PolicyGetDigest_policySession (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyGetDigest(PolicyGetDigest_In* in, PolicyGetDigest_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYGETDIGEST_FP_H_
#endif    // CC_PolicyGetDigest
