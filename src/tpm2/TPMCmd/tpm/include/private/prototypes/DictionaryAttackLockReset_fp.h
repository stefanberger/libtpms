// SPDX-License-Identifier: BSD-2-Clause


#if CC_DictionaryAttackLockReset  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_DICTIONARYATTACKLOCKRESET_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_DICTIONARYATTACKLOCKRESET_FP_H_

// Input/output structure definitions

typedef struct
{
    TPMI_RH_LOCKOUT lockHandle;
} DictionaryAttackLockReset_In;

typedef struct
{
} DictionaryAttackLockReset_Out;

// Response code modifiers
#    define RC_DictionaryAttackLockReset_lockHandle (TPM_RC_H + TPM_RC_1)

// Function prototype
TPM_RC
TPM2_DictionaryAttackLockReset(DictionaryAttackLockReset_In*  in,
                               DictionaryAttackLockReset_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_DICTIONARYATTACKLOCKRESET_FP_H_
#endif    // CC_DictionaryAttackLockReset
