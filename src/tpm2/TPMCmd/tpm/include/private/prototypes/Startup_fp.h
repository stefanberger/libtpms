// SPDX-License-Identifier: BSD-2-Clause

#if CC_Startup  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_STARTUP_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_STARTUP_FP_H_

// Input/output structure definitions

typedef struct
{
    TPM_SU startupType;
} Startup_In;

typedef struct
{
} Startup_Out;

// Response code modifiers
#    define RC_Startup_startupType (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_Startup(Startup_In* in, Startup_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_STARTUP_FP_H_
#endif    // CC_Startup
