// SPDX-License-Identifier: BSD-2-Clause


#if CC_Rewrap  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_REWRAP_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_REWRAP_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_DH_OBJECT         oldParent;
    TPMI_DH_OBJECT         newParent;
    TPM2B_PRIVATE          inDuplicate;
    TPM2B_NAME             name;
    TPM2B_ENCRYPTED_SECRET inSymSeed;
} Rewrap_In;

typedef struct
{
    TPM2B_PRIVATE          outDuplicate;
    TPM2B_ENCRYPTED_SECRET outSymSeed;
} Rewrap_Out;

// Response code modifiers
#    define RC_Rewrap_oldParent   (TPM_RC_H + TPM_RC_1)
#    define RC_Rewrap_newParent   (TPM_RC_H + TPM_RC_2)
#    define RC_Rewrap_inDuplicate (TPM_RC_P + TPM_RC_1)
#    define RC_Rewrap_name        (TPM_RC_P + TPM_RC_2)
#    define RC_Rewrap_inSymSeed   (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_Rewrap(Rewrap_In* in, Rewrap_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_REWRAP_FP_H_
#endif    // CC_Rewrap
