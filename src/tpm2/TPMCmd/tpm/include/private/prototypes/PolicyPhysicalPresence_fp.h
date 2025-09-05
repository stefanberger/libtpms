// SPDX-License-Identifier: BSD-2-Clause


#if CC_PolicyPhysicalPresence  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPHYSICALPRESENCE_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPHYSICALPRESENCE_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_SH_POLICY policySession;
} PolicyPhysicalPresence_In;

typedef struct
{
} PolicyPhysicalPresence_Out;

// Response code modifiers
#    define RC_PolicyPhysicalPresence_policySession (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_PolicyPhysicalPresence(PolicyPhysicalPresence_In*  in,
                            PolicyPhysicalPresence_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_POLICYPHYSICALPRESENCE_FP_H_
#endif    // CC_PolicyPhysicalPresence
