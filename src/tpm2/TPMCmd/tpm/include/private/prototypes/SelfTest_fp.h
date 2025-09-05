// SPDX-License-Identifier: BSD-2-Clause


#if CC_SelfTest  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_SELFTEST_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_SELFTEST_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_YES_NO fullTest;
} SelfTest_In;

typedef struct
{
} SelfTest_Out;

// Response code modifiers
#    define RC_SelfTest_fullTest (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_SelfTest(SelfTest_In* in, SelfTest_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_SELFTEST_FP_H_
#endif    // CC_SelfTest
