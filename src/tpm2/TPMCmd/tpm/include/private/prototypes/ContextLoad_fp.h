// SPDX-License-Identifier: BSD-2-Clause


#if CC_ContextLoad  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_CONTEXTLOAD_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_CONTEXTLOAD_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMS_CONTEXT context;
} ContextLoad_In;

typedef struct
{
    TPMI_DH_CONTEXT loadedHandle;
} ContextLoad_Out;

// Response code modifiers
#    define RC_ContextLoad_context (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_ContextLoad(ContextLoad_In* in, ContextLoad_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_CONTEXTLOAD_FP_H_
#endif    // CC_ContextLoad
