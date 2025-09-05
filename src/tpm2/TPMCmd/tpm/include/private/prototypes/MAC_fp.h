// SPDX-License-Identifier: BSD-2-Clause


#if CC_MAC  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_MAC_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_MAC_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT      handle;
    TPM2B_MAX_BUFFER    buffer;
    TPMI_ALG_MAC_SCHEME inScheme;
} MAC_In;

typedef struct
{
    TPM2B_DIGEST outMAC;
} MAC_Out;

// Response code modifiers
#    define RC_MAC_handle   (TPM_RC_H + TPM_RC_1)
#    define RC_MAC_buffer   (TPM_RC_P + TPM_RC_1)
#    define RC_MAC_inScheme (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_MAC(MAC_In* in, MAC_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_MAC_FP_H_
#endif    // CC_MAC
