// SPDX-License-Identifier: BSD-2-Clause


#if CC_StirRandom  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_STIRRANDOM_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_STIRRANDOM_FP_H_

// Input/output structure definitions

typedef struct
{
    TPM2B_SENSITIVE_DATA inData;
} StirRandom_In;

typedef struct
{
} StirRandom_Out;

// Response code modifiers
#    define RC_StirRandom_inData (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_StirRandom(StirRandom_In* in, StirRandom_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_STIRRANDOM_FP_H_
#endif    // CC_StirRandom
