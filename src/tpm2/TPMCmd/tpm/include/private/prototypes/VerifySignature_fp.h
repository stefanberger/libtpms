// SPDX-License-Identifier: BSD-2-Clause


#if CC_VerifySignature  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSIGNATURE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSIGNATURE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT keyHandle;
    TPM2B_DIGEST   digest;
    TPMT_SIGNATURE signature;
} VerifySignature_In;

typedef struct
{
    TPMT_TK_VERIFIED validation;
} VerifySignature_Out;

// Response code modifiers
#    define RC_VerifySignature_keyHandle (TPM_RC_H + TPM_RC_1)
#    define RC_VerifySignature_digest    (TPM_RC_P + TPM_RC_1)
#    define RC_VerifySignature_signature (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_VerifySignature(VerifySignature_In* in, VerifySignature_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_VERIFYSIGNATURE_FP_H_
#endif    // CC_VerifySignature
