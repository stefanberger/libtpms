// SPDX-License-Identifier: BSD-2-Clause


#if CC_MakeCredential  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_MAKECREDENTIAL_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_MAKECREDENTIAL_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT handle;
    TPM2B_DIGEST   credential;
    TPM2B_NAME     objectName;
} MakeCredential_In;

typedef struct
{
    TPM2B_ID_OBJECT        credentialBlob;
    TPM2B_ENCRYPTED_SECRET secret;
} MakeCredential_Out;

// Response code modifiers
#    define RC_MakeCredential_handle     (TPM_RC_H + TPM_RC_1)
#    define RC_MakeCredential_credential (TPM_RC_P + TPM_RC_1)
#    define RC_MakeCredential_objectName (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_MakeCredential(MakeCredential_In* in, MakeCredential_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_MAKECREDENTIAL_FP_H_
#endif    // CC_MakeCredential
