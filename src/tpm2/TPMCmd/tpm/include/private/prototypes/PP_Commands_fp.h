// SPDX-License-Identifier: BSD-2-Clause


#if CC_PP_Commands  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_PP_COMMANDS_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_PP_COMMANDS_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PLATFORM auth;
    TPML_CC          setList;
    TPML_CC          clearList;
} PP_Commands_In;

typedef struct
{
} PP_Commands_Out;

// Response code modifiers
#    define RC_PP_Commands_auth      (TPM_RC_H + TPM_RC_1)
#    define RC_PP_Commands_setList   (TPM_RC_P + TPM_RC_1)
#    define RC_PP_Commands_clearList (TPM_RC_P + TPM_RC_2)

// Function prototype
TPM_RC
TPM2_PP_Commands(PP_Commands_In* in, PP_Commands_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_PP_COMMANDS_FP_H_
#endif    // CC_PP_Commands
