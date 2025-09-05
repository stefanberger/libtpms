// SPDX-License-Identifier: BSD-2-Clause


#if CC_SetCommandCodeAuditStatus  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_SETCOMMANDCODEAUDITSTATUS_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_SETCOMMANDCODEAUDITSTATUS_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_PROVISION auth;
    TPMI_ALG_HASH     auditAlg;
    TPML_CC           setList;
    TPML_CC           clearList;
} SetCommandCodeAuditStatus_In;

typedef struct
{
} SetCommandCodeAuditStatus_Out;

// Response code modifiers
#    define RC_SetCommandCodeAuditStatus_auth      (TPM_RC_H + TPM_RC_1)
#    define RC_SetCommandCodeAuditStatus_auditAlg  (TPM_RC_P + TPM_RC_1)
#    define RC_SetCommandCodeAuditStatus_setList   (TPM_RC_P + TPM_RC_2)
#    define RC_SetCommandCodeAuditStatus_clearList (TPM_RC_P + TPM_RC_3)

// Function prototype
TPM_RC
TPM2_SetCommandCodeAuditStatus(SetCommandCodeAuditStatus_In*  in,
                               SetCommandCodeAuditStatus_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_SETCOMMANDCODEAUDITSTATUS_FP_H_
#endif    // CC_SetCommandCodeAuditStatus
