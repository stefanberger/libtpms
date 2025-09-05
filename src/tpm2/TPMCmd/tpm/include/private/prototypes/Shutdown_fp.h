// SPDX-License-Identifier: BSD-2-Clause


#if CC_Shutdown  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_SHUTDOWN_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_SHUTDOWN_FP_H_

// Input/output structure definitions

typedef struct
{
    TPM_SU shutdownType;
} Shutdown_In;

typedef struct
{
} Shutdown_Out;

// Response code modifiers
#    define RC_Shutdown_shutdownType (TPM_RC_P + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_Shutdown(Shutdown_In* in, Shutdown_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_SHUTDOWN_FP_H_
#endif    // CC_Shutdown
