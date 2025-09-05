// SPDX-License-Identifier: BSD-2-Clause


#if CC_TestParms  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_TESTPARMS_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_TESTPARMS_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMT_PUBLIC_PARMS parameters;
} TestParms_In;

typedef struct
{
} TestParms_Out;

// Response code modifiers
#    define RC_TestParms_parameters (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_TestParms(TestParms_In* in, TestParms_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_TESTPARMS_FP_H_
#endif    // CC_TestParms
