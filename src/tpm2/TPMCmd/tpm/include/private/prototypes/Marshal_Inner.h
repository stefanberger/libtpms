// SPDX-License-Identifier: BSD-2-Clause

#ifndef _MARSHAL_INNER_H_
#define _MARSHAL_INNER_H_

#include <tpm_public/TpmTypes.h>
#include <tpm_public/BaseTypes.h>

// This file declares the "MarshalUnmarshal" primitives which are inlined as
// "Marshal" and "Unmarshal" elsewhere.

// Table "Definition of Base Types" (Part 2: Structures)
//   UINT8 definition
TPM_RC UINT8_MarshalUnmarshal(
    UINT8* target, BYTE** buffer, INT32* size, BOOL marshal);

//   UINT16 definition
TPM_RC UINT16_MarshalUnmarshal(
    UINT16* target, BYTE** buffer, INT32* size, BOOL marshal);

//   UINT32 definition
TPM_RC UINT32_MarshalUnmarshal(
    UINT32* target, BYTE** buffer, INT32* size, BOOL marshal);

//   UINT64 definition
TPM_RC UINT64_MarshalUnmarshal(
    UINT64* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_CC Constants" (Part 2: Structures)
TPM_RC TPM_CC_MarshalUnmarshal(
    TPM_CC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_ECC_CURVE Constants" (Part 2: Structures)
TPM_RC TPM_ECC_CURVE_MarshalUnmarshal(
    TPM_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_CLOCK_ADJUST Constants" (Part 2: Structures)
TPM_RC TPM_CLOCK_ADJUST_MarshalUnmarshal(
    TPM_CLOCK_ADJUST* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_EO Constants" (Part 2: Structures)
TPM_RC TPM_EO_MarshalUnmarshal(
    TPM_EO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_SU Constants" (Part 2: Structures)
TPM_RC TPM_SU_MarshalUnmarshal(
    TPM_SU* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_SE Constants" (Part 2: Structures)
TPM_RC TPM_SE_MarshalUnmarshal(
    TPM_SE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_CAP Constants" (Part 2: Structures)
TPM_RC TPM_CAP_MarshalUnmarshal(
    TPM_CAP* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_ALGORITHM Bits" (Part 2: Structures)
TPM_RC TPMA_ALGORITHM_MarshalUnmarshal(
    TPMA_ALGORITHM* target, BYTE** buffer, INT32* size, BOOL marshal);
// Table "Definition of TPMA_OBJECT Bits" (Part 2: Structures)
TPM_RC TPMA_OBJECT_MarshalUnmarshal(
    TPMA_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_SESSION Bits" (Part 2: Structures)
TPM_RC TPMA_SESSION_MarshalUnmarshal(
    TPMA_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_LOCALITY Bits" (Part 2: Structures)
TPM_RC TPMA_LOCALITY_MarshalUnmarshal(
    TPMA_LOCALITY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_CC Bits" (Part 2: Structures)
TPM_RC TPMA_CC_MarshalUnmarshal(
    TPMA_CC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_ACT Bits" (Part 2: Structures)
TPM_RC TPMA_ACT_MarshalUnmarshal(
    TPMA_ACT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_YES_NO Type" (Part 2: Structures)
TPM_RC TPMI_YES_NO_MarshalUnmarshal(
    TPMI_YES_NO* target, BYTE** buffer, INT32* size, BOOL marshal);

typedef struct
{
    TPM_HANDLE min;
    TPM_HANDLE max;
} TPM_HANDLE_RANGE;

// Internal helper for unmarshaling and checking a TPM_HANDLE against a list of
// valid ranges.
TPM_RC TPM_HANDLE_MarshalUnmarshal(TPM_HANDLE*             target,
                                   BYTE**                  buffer,
                                   INT32*                  size,
                                   BOOL                    marshal,
                                   const TPM_HANDLE_RANGE* ranges,
                                   INT32                   rangeCount);

TPM_RC TPMI_DH_OBJECT_Plus_MarshalUnmarshal(
    TPMI_DH_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_DH_OBJECT_MarshalUnmarshal(
    TPMI_DH_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC aTPMI_DH_OBJECT_FlaggedMarshalUnmarshal(
    TPMI_DH_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_DH_OBJECT_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_DH_OBJECT_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_DH_PARENT Type" (Part 2: Structures)
TPM_RC TPMI_DH_PARENT_Plus_MarshalUnmarshal(
    TPMI_DH_PARENT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_DH_PERSISTENT Type" (Part 2: Structures)
TPM_RC TPMI_DH_PERSISTENT_MarshalUnmarshal(
    TPMI_DH_PERSISTENT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_DH_ENTITY Type" (Part 2: Structures)
TPM_RC TPMI_DH_ENTITY_Plus_MarshalUnmarshal(
    TPMI_DH_ENTITY* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_DH_ENTITY_MarshalUnmarshal(
    TPMI_DH_ENTITY* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_DH_ENTITY_FlaggedMarshalUnmarshal(
    TPMI_DH_ENTITY* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_DH_ENTITY_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_DH_ENTITY_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_DH_PCR Type" (Part 2: Structures)
TPM_RC TPMI_DH_PCR_Plus_MarshalUnmarshal(
    TPMI_DH_PCR* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_DH_PCR_MarshalUnmarshal(
    TPMI_DH_PCR* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_DH_PCR_FlaggedMarshalUnmarshal(
    TPMI_DH_PCR* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_DH_PCR_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_DH_PCR_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_SH_AUTH_SESSION Type" (Part 2: Structures)
TPM_RC TPMI_SH_AUTH_SESSION_Plus_MarshalUnmarshal(
    TPMI_SH_AUTH_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_SH_AUTH_SESSION_MarshalUnmarshal(
    TPMI_SH_AUTH_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_SH_AUTH_SESSION_FlaggedMarshalUnmarshal(
    TPMI_SH_AUTH_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_SH_AUTH_SESSION_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_SH_AUTH_SESSION_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_SH_HMAC Type" (Part 2: Structures)
TPM_RC TPMI_SH_HMAC_MarshalUnmarshal(
    TPMI_SH_HMAC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_SH_POLICY Type" (Part 2: Structures)
TPM_RC TPMI_SH_POLICY_MarshalUnmarshal(
    TPMI_SH_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_DH_CONTEXT Type" (Part 2: Structures)
TPM_RC TPMI_DH_CONTEXT_MarshalUnmarshal(
    TPMI_DH_CONTEXT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_DH_SAVED Type" (Part 2: Structures)
TPM_RC TPMI_DH_SAVED_MarshalUnmarshal(
    TPMI_DH_SAVED* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_HIERARCHY Type" (Part 2: Structures)
TPM_RC TPMI_RH_HIERARCHY_MarshalUnmarshal(
    TPMI_RH_HIERARCHY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_ENABLES Type" (Part 2: Structures)
TPM_RC TPMI_RH_ENABLES_Plus_MarshalUnmarshal(
    TPMI_RH_ENABLES* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_RH_ENABLES_MarshalUnmarshal(
    TPMI_RH_ENABLES* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_RH_ENABLES_FlaggedMarshalUnmarshal(
    TPMI_RH_ENABLES* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_RH_ENABLES_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_RH_ENABLES_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_RH_HIERARCHY_AUTH Type" (Part 2: Structures)
TPM_RC TPMI_RH_HIERARCHY_AUTH_MarshalUnmarshal(
    TPMI_RH_HIERARCHY_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_HIERARCHY_POLICY Type" (Part 2: Structures)
TPM_RC TPMI_RH_HIERARCHY_POLICY_MarshalUnmarshal(
    TPMI_RH_HIERARCHY_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_BASE_HIERARCHY Type" (Part 2: Structures)
TPM_RC TPMI_RH_BASE_HIERARCHY_MarshalUnmarshal(
    TPMI_RH_BASE_HIERARCHY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_PLATFORM Type" (Part 2: Structures)
TPM_RC TPMI_RH_PLATFORM_MarshalUnmarshal(
    TPMI_RH_PLATFORM* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_OWNER Type" (Part 2: Structures)
TPM_RC TPMI_RH_OWNER_Plus_MarshalUnmarshal(
    TPMI_RH_OWNER* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_RH_OWNER_MarshalUnmarshal(
    TPMI_RH_OWNER* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_RH_OWNER_FlaggedMarshalUnmarshal(
    TPMI_RH_OWNER* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_RH_OWNER_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_RH_OWNER_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_RH_ENDORSEMENT Type" (Part 2: Structures)
TPM_RC TPMI_RH_ENDORSEMENT_Plus_MarshalUnmarshal(
    TPMI_RH_ENDORSEMENT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_RH_ENDORSEMENT_MarshalUnmarshal(
    TPMI_RH_ENDORSEMENT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_RH_ENDORSEMENT_FlaggedMarshalUnmarshal(
    TPMI_RH_ENDORSEMENT* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_RH_ENDORSEMENT_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_RH_ENDORSEMENT_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_RH_PROVISION Type" (Part 2: Structures)
TPM_RC TPMI_RH_PROVISION_MarshalUnmarshal(
    TPMI_RH_PROVISION* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_CLEAR Type" (Part 2: Structures)
TPM_RC TPMI_RH_CLEAR_MarshalUnmarshal(
    TPMI_RH_CLEAR* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_NV_AUTH Type" (Part 2: Structures)
TPM_RC TPMI_RH_NV_AUTH_MarshalUnmarshal(
    TPMI_RH_NV_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_LOCKOUT Type" (Part 2: Structures)
TPM_RC TPMI_RH_LOCKOUT_MarshalUnmarshal(
    TPMI_RH_LOCKOUT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_NV_INDEX Type" (Part 2: Structures)
TPM_RC TPMI_RH_NV_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_NV_DEFINED_INDEX Type" (Part 2: Structures)
TPM_RC TPMI_RH_NV_DEFINED_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_DEFINED_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_NV_LEGACY_INDEX Type" (Part 2: Structures)
TPM_RC TPMI_RH_NV_LEGACY_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_LEGACY_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_NV_EXP_INDEX Type" (Part 2: Structures)
TPM_RC TPMI_RH_NV_EXP_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_EXP_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RH_ACT Type" (Part 2: Structures)
TPM_RC TPMI_RH_ACT_MarshalUnmarshal(
    TPMI_RH_ACT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Internal helper for unmarshaling and checking a TPM_ALG_ID against a list of
// valid values. Returns `error` if the value wasn't one of the expected values.
TPM_RC TPM_ALG_ID_MarshalUnmarshal(TPM_ALG_ID*       target,
                                   BYTE**            buffer,
                                   INT32*            size,
                                   BOOL              marshal,
                                   const TPM_ALG_ID* values,
                                   INT32             valuesCount,
                                   TPM_RC            error);

// Table "Definition of TPMI_ALG_HASH Type" (Part 2: Structures)
TPM_RC TPMI_ALG_HASH_Plus_MarshalUnmarshal(
    TPMI_ALG_HASH* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_HASH_MarshalUnmarshal(
    TPMI_ALG_HASH* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
    TPMI_ALG_HASH* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_HASH_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_ALG_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_SYM Type" (Part 2: Structures)
TPM_RC TPMI_ALG_SYM_Plus_MarshalUnmarshal(
    TPMI_ALG_SYM* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_SYM_MarshalUnmarshal(
    TPMI_ALG_SYM* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_SYM_FlaggedMarshalUnmarshal(
    TPMI_ALG_SYM* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_SYM_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_ALG_SYM_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_SYM_OBJECT Type" (Part 2: Structures)
TPM_RC TPMI_ALG_SYM_OBJECT_Plus_MarshalUnmarshal(
    TPMI_ALG_SYM_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_SYM_OBJECT_MarshalUnmarshal(
    TPMI_ALG_SYM_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_SYM_OBJECT_FlaggedMarshalUnmarshal(
    TPMI_ALG_SYM_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_SYM_OBJECT_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_SYM_OBJECT_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_SYM_MODE Type" (Part 2: Structures)
TPM_RC TPMI_ALG_SYM_MODE_Plus_MarshalUnmarshal(
    TPMI_ALG_SYM_MODE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_SYM_MODE_MarshalUnmarshal(
    TPMI_ALG_SYM_MODE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_SYM_MODE_FlaggedMarshalUnmarshal(
    TPMI_ALG_SYM_MODE* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_SYM_MODE_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_ALG_SYM_MODE_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_KDF Type" (Part 2: Structures)
TPM_RC TPMI_ALG_KDF_Plus_MarshalUnmarshal(
    TPMI_ALG_KDF* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_KDF_MarshalUnmarshal(
    TPMI_ALG_KDF* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_KDF_FlaggedMarshalUnmarshal(
    TPMI_ALG_KDF* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_KDF_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_ALG_KDF_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_SIG_SCHEME Type" (Part 2: Structures)
TPM_RC TPMI_ALG_SIG_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_SIG_SCHEME_MarshalUnmarshal(
    TPMI_ALG_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_SIG_SCHEME_FlaggedMarshalUnmarshal(
    TPMI_ALG_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_SIG_SCHEME_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_SIG_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ECC_KEY_EXCHANGE Type" (Part 2: Structures)
TPM_RC TPMI_ECC_KEY_EXCHANGE_Plus_MarshalUnmarshal(
    TPMI_ECC_KEY_EXCHANGE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ECC_KEY_EXCHANGE_MarshalUnmarshal(
    TPMI_ECC_KEY_EXCHANGE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ECC_KEY_EXCHANGE_FlaggedMarshalUnmarshal(
    TPMI_ECC_KEY_EXCHANGE* target,
    BYTE**                 buffer,
    INT32*                 size,
    BOOL                   marshal,
    BOOL                   flag)
{
    if(flag)
    {
        return TPMI_ECC_KEY_EXCHANGE_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ECC_KEY_EXCHANGE_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ST_COMMAND_TAG Type" (Part 2: Structures)
TPM_RC TPMI_ST_COMMAND_TAG_MarshalUnmarshal(
    TPMI_ST_COMMAND_TAG* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_ALG_MAC_SCHEME Type" (Part 2: Structures)
TPM_RC TPMI_ALG_MAC_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_MAC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_MAC_SCHEME_MarshalUnmarshal(
    TPMI_ALG_MAC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_MAC_SCHEME_FlaggedMarshalUnmarshal(
    TPMI_ALG_MAC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_MAC_SCHEME_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_MAC_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_CIPHER_MODE Type" (Part 2: Structures)
TPM_RC TPMI_ALG_CIPHER_MODE_Plus_MarshalUnmarshal(
    TPMI_ALG_CIPHER_MODE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_CIPHER_MODE_MarshalUnmarshal(
    TPMI_ALG_CIPHER_MODE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_CIPHER_MODE_FlaggedMarshalUnmarshal(
    TPMI_ALG_CIPHER_MODE* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_CIPHER_MODE_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_CIPHER_MODE_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMS_EMPTY Structure" (Part 2: Structures)
TPM_RC TPMS_EMPTY_MarshalUnmarshal(
    TPMS_EMPTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_ALGORITHM_DESCRIPTION Structure" (Part 2: Structures)
// IMPORTANT: 'marshal' is always assumed to be TRUE because no Unmarshal
// routine is needed.
TPM_RC TPMS_ALGORITHM_DESCRIPTION_MarshalUnmarshal(
    TPMS_ALGORITHM_DESCRIPTION* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_HA Union" (Part 2: Structures)
TPM_RC TPMU_HA_MarshalUnmarshal(
    TPMU_HA* target, BYTE** buffer, INT32* size, BOOL marshal, TPM_ALG_ID selector);

// Table "Definition of TPMT_HA Structure" (Part 2: Structures)
TPM_RC TPMT_HA_Plus_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_HA_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_HA_FlaggedMarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_HA_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_HA_MarshalUnmarshal(target, buffer, size, marshal);
}

// Internal helper that marshals/unmarshals a generic 2B of a given max size.
TPM_RC
TPM2B_MarshalUnmarshal(
    TPM2B* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 maxSize);

// Table "Definition of TPM2B_DIGEST Structure" (Part 2: Structures)
TPM_RC TPM2B_DIGEST_MarshalUnmarshal(
    TPM2B_DIGEST* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_DATA_MarshalUnmarshal(
    TPM2B_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_NONCE Structure" (Part 2: Structures)
TPM_RC TPM2B_NONCE_MarshalUnmarshal(
    TPM2B_NONCE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_AUTH Structure" (Part 2: Structures)
TPM_RC TPM2B_AUTH_MarshalUnmarshal(
    TPM2B_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_EVENT Structure" (Part 2: Structures)
TPM_RC TPM2B_EVENT_MarshalUnmarshal(
    TPM2B_EVENT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_MAX_BUFFER Structure" (Part 2: Structures)
TPM_RC TPM2B_MAX_BUFFER_MarshalUnmarshal(
    TPM2B_MAX_BUFFER* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_MAX_NV_BUFFER Structure" (Part 2: Structures)
TPM_RC TPM2B_MAX_NV_BUFFER_MarshalUnmarshal(
    TPM2B_MAX_NV_BUFFER* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_TIMEOUT Structure" (Part 2: Structures)
TPM_RC TPM2B_TIMEOUT_MarshalUnmarshal(
    TPM2B_TIMEOUT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_IV Structure" (Part 2: Structures)
TPM_RC TPM2B_IV_MarshalUnmarshal(
    TPM2B_IV* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_VENDOR_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPM2B_VENDOR_PROPERTY_MarshalUnmarshal(
    TPM2B_VENDOR_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_NAME Structure" (Part 2: Structures)
TPM_RC TPM2B_NAME_MarshalUnmarshal(
    TPM2B_NAME* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_PCR_SELECT Structure" (Part 2: Structures)
TPM_RC TPMS_PCR_SELECT_MarshalUnmarshal(
    TPMS_PCR_SELECT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_PCR_SELECTION Structure" (Part 2: Structures)
TPM_RC TPMS_PCR_SELECTION_MarshalUnmarshal(
    TPMS_PCR_SELECTION* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMT_TK_CREATION Structure" (Part 2: Structures)
TPM_RC TPMT_TK_CREATION_MarshalUnmarshal(
    TPMT_TK_CREATION* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMT_TK_VERIFIED Structure" (Part 2: Structures)
TPM_RC TPMT_TK_VERIFIED_MarshalUnmarshal(
    TPMT_TK_VERIFIED* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMT_TK_AUTH Structure" (Part 2: Structures)
TPM_RC TPMT_TK_AUTH_MarshalUnmarshal(
    TPMT_TK_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMT_TK_HASHCHECK Structure" (Part 2: Structures)
TPM_RC TPMT_TK_HASHCHECK_MarshalUnmarshal(
    TPMT_TK_HASHCHECK* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_ALG_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPMS_ALG_PROPERTY_MarshalUnmarshal(
    TPMS_ALG_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_TAGGED_PROPERTY Structure" (Part 2: Structures)
// IMPORTANT: 'marshal' is always assumed to be TRUE because no Unmarshal
// routine is needed.
TPM_RC TPMS_TAGGED_PROPERTY_MarshalUnmarshal(
    TPMS_TAGGED_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_TAGGED_PCR_SELECT Structure" (Part 2: Structures)
TPM_RC TPMS_TAGGED_PCR_SELECT_MarshalUnmarshal(
    TPMS_TAGGED_PCR_SELECT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_TAGGED_POLICY Structure" (Part 2: Structures)
TPM_RC TPMS_TAGGED_POLICY_MarshalUnmarshal(
    TPMS_TAGGED_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_ACT_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_ACT_DATA_MarshalUnmarshal(
    TPMS_ACT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

#if SEC_CHANNEL_SUPPORT
// Table "Definition of TPMS_SPDM_SESSION_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_SPDM_SESSION_INFO_MarshalUnmarshal(
    TPMS_SPDM_SESSION_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);
#endif  // SEC_CHANNEL_SUPPORT

// Table "Definition of TPML_CC Structure" (Part 2: Structures)
TPM_RC TPML_CC_MarshalUnmarshal(
    TPML_CC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_CCA Structure" (Part 2: Structures)
TPM_RC TPML_CCA_MarshalUnmarshal(
    TPML_CCA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_ALG Structure" (Part 2: Structures)
TPM_RC TPML_ALG_MarshalUnmarshal(
    TPML_ALG* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_HANDLE Structure" (Part 2: Structures)
TPM_RC TPML_HANDLE_MarshalUnmarshal(
    TPML_HANDLE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_DIGEST Structure" (Part 2: Structures)
TPM_RC TPML_DIGEST_MarshalUnmarshal(
    TPML_DIGEST* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_DIGEST_VALUES Structure" (Part 2: Structures)
TPM_RC TPML_DIGEST_VALUES_MarshalUnmarshal(
    TPML_DIGEST_VALUES* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_PCR_SELECTION Structure" (Part 2: Structures)
TPM_RC TPML_PCR_SELECTION_MarshalUnmarshal(
    TPML_PCR_SELECTION* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_ALG_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_ALG_PROPERTY_MarshalUnmarshal(
    TPML_ALG_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_TAGGED_TPM_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_TAGGED_TPM_PROPERTY_MarshalUnmarshal(
    TPML_TAGGED_TPM_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_TAGGED_PCR_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_TAGGED_PCR_PROPERTY_MarshalUnmarshal(
    TPML_TAGGED_PCR_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_ECC_CURVE Structure" (Part 2: Structures)
TPM_RC TPML_ECC_CURVE_MarshalUnmarshal(
    TPML_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_TAGGED_POLICY Structure" (Part 2: Structures)
TPM_RC TPML_TAGGED_POLICY_MarshalUnmarshal(
    TPML_TAGGED_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_ACT_DATA Structure" (Part 2: Structures)
TPM_RC TPML_ACT_DATA_MarshalUnmarshal(
    TPML_ACT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPML_VENDOR_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_VENDOR_PROPERTY_MarshalUnmarshal(
    TPML_VENDOR_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_CAPABILITIES Union" (Part 2: Structures)
TPM_RC TPMU_CAPABILITIES_MarshalUnmarshal(TPMU_CAPABILITIES* target,
                                          BYTE**             buffer,
                                          INT32*             size,
                                          BOOL               marshal,
                                          TPM_CAP            selector);

// Table "Definition of TPMS_CAPABILITY_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_CAPABILITY_DATA_MarshalUnmarshal(
    TPMS_CAPABILITY_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_SET_CAPABILITIES Structure" (Part 2: Structures)
TPM_RC TPMU_SET_CAPABILITIES_MarshalUnmarshal(TPMU_SET_CAPABILITIES* target,
                                              BYTE**                 buffer,
                                              INT32*                 size,
                                              BOOL                   marshal,
                                              TPM_CAP                selector);

// Table "Definition of TPMS_SET_CAPABILITY_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_SET_CAPABILITY_DATA_MarshalUnmarshal(
    TPMS_SET_CAPABILITY_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_SET_CAPABILITY_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_SET_CAPABILITY_DATA_MarshalUnmarshal(
    TPM2B_SET_CAPABILITY_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_CLOCK_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_CLOCK_INFO_MarshalUnmarshal(
    TPMS_CLOCK_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_TIME_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_TIME_INFO_MarshalUnmarshal(
    TPMS_TIME_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_TIME_ATTEST_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_TIME_ATTEST_INFO_MarshalUnmarshal(
    TPMS_TIME_ATTEST_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_CERTIFY_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_CERTIFY_INFO_MarshalUnmarshal(
    TPMS_CERTIFY_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_QUOTE_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_QUOTE_INFO_MarshalUnmarshal(
    TPMS_QUOTE_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_COMMAND_AUDIT_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_COMMAND_AUDIT_INFO_MarshalUnmarshal(
    TPMS_COMMAND_AUDIT_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_SESSION_AUDIT_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_SESSION_AUDIT_INFO_MarshalUnmarshal(
    TPMS_SESSION_AUDIT_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_CREATION_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_CREATION_INFO_MarshalUnmarshal(
    TPMS_CREATION_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_NV_CERTIFY_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_NV_CERTIFY_INFO_MarshalUnmarshal(
    TPMS_NV_CERTIFY_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_NV_DIGEST_CERTIFY_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_NV_DIGEST_CERTIFY_INFO_MarshalUnmarshal(
    TPMS_NV_DIGEST_CERTIFY_INFO* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_ATTEST Union" (Part 2: Structures)
TPM_RC TPMU_ATTEST_MarshalUnmarshal(
    TPMU_ATTEST* target, BYTE** buffer, INT32* size, BOOL marshal, TPM_ST selector);

// Table "Definition of TPMS_ATTEST Structure" (Part 2: Structures)
TPM_RC TPMS_ATTEST_MarshalUnmarshal(
    TPMS_ATTEST* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_ATTEST Structure" (Part 2: Structures)
TPM_RC TPM2B_ATTEST_MarshalUnmarshal(
    TPM2B_ATTEST* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_AUTH_COMMAND Structure" (Part 2: Structures)
TPM_RC TPMS_AUTH_COMMAND_MarshalUnmarshal(
    TPMS_AUTH_COMMAND* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_AUTH_RESPONSE Structure" (Part 2: Structures)
TPM_RC TPMS_AUTH_RESPONSE_MarshalUnmarshal(
    TPMS_AUTH_RESPONSE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_AES_KEY_BITS Type" (Part 2: Structures)
TPM_RC TPMI_AES_KEY_BITS_MarshalUnmarshal(
    TPMI_AES_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_SM4_KEY_BITS Type" (Part 2: Structures)
TPM_RC TPMI_SM4_KEY_BITS_MarshalUnmarshal(
    TPMI_SM4_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_CAMELLIA_KEY_BITS Type" (Part 2: Structures)
TPM_RC TPMI_CAMELLIA_KEY_BITS_MarshalUnmarshal(
    TPMI_CAMELLIA_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_SYM_KEY_BITS Union" (Part 2: Structures)
TPM_RC TPMU_SYM_KEY_BITS_MarshalUnmarshal(TPMU_SYM_KEY_BITS* target,
                                          BYTE**             buffer,
                                          INT32*             size,
                                          BOOL               marshal,
                                          TPM_ALG_ID         selector);

// Table "Definition of TPMU_SYM_MODE Union" (Part 2: Structures)
TPM_RC TPMU_SYM_MODE_MarshalUnmarshal(TPMU_SYM_MODE* target,
                                      BYTE**         buffer,
                                      INT32*         size,
                                      BOOL           marshal,
                                      TPM_ALG_ID     selector);

// Table "Definition of TPMT_SYM_DEF Structure" (Part 2: Structures)
TPM_RC TPMT_SYM_DEF_Plus_MarshalUnmarshal(
    TPMT_SYM_DEF* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_SYM_DEF_MarshalUnmarshal(
    TPMT_SYM_DEF* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_SYM_DEF_FlaggedMarshalUnmarshal(
    TPMT_SYM_DEF* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_SYM_DEF_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_SYM_DEF_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMT_SYM_DEF_OBJECT Structure" (Part 2: Structures)
TPM_RC TPMT_SYM_DEF_OBJECT_Plus_MarshalUnmarshal(
    TPMT_SYM_DEF_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_SYM_DEF_OBJECT_MarshalUnmarshal(
    TPMT_SYM_DEF_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_SYM_DEF_OBJECT_FlaggedMarshalUnmarshal(
    TPMT_SYM_DEF_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_SYM_DEF_OBJECT_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMT_SYM_DEF_OBJECT_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPM2B_SYM_KEY Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_SYM_KEY_MarshalUnmarshal(
    TPM2B_SYM_KEY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_SYM_KEY_BYTES <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_SYM_KEY_BYTES);
}

// Table "Definition of TPMS_SYMCIPHER_PARMS Structure" (Part 2: Structures)
TPM_RC TPMS_SYMCIPHER_PARMS_MarshalUnmarshal(
    TPMS_SYMCIPHER_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_LABEL Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_LABEL_MarshalUnmarshal(
    TPM2B_LABEL* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(LABEL_MAX_BUFFER <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, LABEL_MAX_BUFFER);
}

// Table "Definition of TPMS_DERIVE Structure" (Part 2: Structures)
TPM_RC TPMS_DERIVE_MarshalUnmarshal(
    TPMS_DERIVE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_DERIVE Structure" (Part 2: Structures)
TPM_RC TPM2B_DERIVE_MarshalUnmarshal(
    TPM2B_DERIVE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_SENSITIVE_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_SENSITIVE_DATA_MarshalUnmarshal(
    TPM2B_SENSITIVE_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_SENSITIVE_CREATE Structure" (Part 2: Structures)
TPM_RC TPMS_SENSITIVE_CREATE_MarshalUnmarshal(
    TPMS_SENSITIVE_CREATE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_SENSITIVE_CREATE Structure" (Part 2: Structures)
TPM_RC TPM2B_SENSITIVE_CREATE_MarshalUnmarshal(
    TPM2B_SENSITIVE_CREATE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_SCHEME_HASH Structure" (Part 2: Structures)
TPM_RC TPMS_SCHEME_HASH_MarshalUnmarshal(
    TPMS_SCHEME_HASH* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_SCHEME_ECDAA Structure" (Part 2: Structures)
TPM_RC TPMS_SCHEME_ECDAA_MarshalUnmarshal(
    TPMS_SCHEME_ECDAA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_ALG_KEYEDHASH_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC
TPMI_ALG_KEYEDHASH_SCHEME_MarshalUnmarshal(
    TPMI_ALG_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_KEYEDHASH_SCHEME_FlaggedMarshalUnmarshal(
    TPMI_ALG_KEYEDHASH_SCHEME* target,
    BYTE**                     buffer,
    INT32*                     size,
    BOOL                       marshal,
    BOOL                       flag)
{
    if(flag)
    {
        return TPMI_ALG_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_KEYEDHASH_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_KEYEDHASH_SCHEME Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_SCHEME_HMAC_MarshalUnmarshal(
    TPMS_SCHEME_HMAC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(
        (TPMS_SCHEME_HASH*)target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_KEYEDHASH_SCHEME Structure" (Part 2: Structures)
TPM_RC TPMS_SCHEME_XOR_MarshalUnmarshal(
    TPMS_SCHEME_XOR* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_SCHEME_KEYEDHASH Union" (Part 2: Structures)
TPM_RC TPMU_SCHEME_KEYEDHASH_MarshalUnmarshal(TPMU_SCHEME_KEYEDHASH* target,
                                              BYTE**                 buffer,
                                              INT32*                 size,
                                              BOOL                   marshal,
                                              TPM_ALG_ID             selector);

// Table "Definition of TPMT_KEYEDHASH_SCHEME Structure" (Part 2: Structures)
TPM_RC TPMT_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
    TPMT_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_KEYEDHASH_SCHEME_MarshalUnmarshal(
    TPMT_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_KEYEDHASH_SCHEME_FlaggedMarshalUnmarshal(
    TPMT_KEYEDHASH_SCHEME* target,
    BYTE**                 buffer,
    INT32*                 size,
    BOOL                   marshal,
    BOOL                   flag)
{
    if(flag)
    {
        return TPMT_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMT_KEYEDHASH_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of (RSA) Types for RSA Signature Schemes" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_SIG_SCHEME_RSASSA_MarshalUnmarshal(
    TPMS_SIG_SCHEME_RSASSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIG_SCHEME_RSAPSS_MarshalUnmarshal(
    TPMS_SIG_SCHEME_RSAPSS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of (ECC) Types for ECC Signature Schemes" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_SIG_SCHEME_ECDSA_MarshalUnmarshal(
    TPMS_SIG_SCHEME_ECDSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIG_SCHEME_ECDAA_MarshalUnmarshal(
    TPMS_SIG_SCHEME_ECDAA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_ECDAA_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIG_SCHEME_SM2_MarshalUnmarshal(
    TPMS_SIG_SCHEME_SM2* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIG_SCHEME_ECSCHNORR_MarshalUnmarshal(
    TPMS_SIG_SCHEME_ECSCHNORR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMU_SIG_SCHEME Union" (Part 2: Structures)
TPM_RC TPMU_SIG_SCHEME_MarshalUnmarshal(TPMU_SIG_SCHEME* target,
                                        BYTE**           buffer,
                                        INT32*           size,
                                        BOOL             marshal,
                                        TPM_ALG_ID       selector);

// Table "Definition of TPMT_SIG_SCHEME Structure" (Part 2: Structures)
TPM_RC TPMT_SIG_SCHEME_Plus_MarshalUnmarshal(
    TPMT_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_SIG_SCHEME_MarshalUnmarshal(
    TPMT_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_SIG_SCHEME_FlaggedMarshalUnmarshal(
    TPMT_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_SIG_SCHEME_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_SIG_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of Types for RSA Encryption Schemes" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_ENC_SCHEME_RSAES_MarshalUnmarshal(
    TPMS_ENC_SCHEME_RSAES* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_EMPTY_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_ENC_SCHEME_OAEP_MarshalUnmarshal(
    TPMS_ENC_SCHEME_OAEP* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of Types for (ECC) ECC Key Exchange" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_KEY_SCHEME_ECDH_MarshalUnmarshal(
    TPMS_KEY_SCHEME_ECDH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_KEY_SCHEME_SM2_MarshalUnmarshal(
    TPMS_KEY_SCHEME_SM2* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_KEY_SCHEME_ECMQV_MarshalUnmarshal(
    TPMS_KEY_SCHEME_ECMQV* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of Types for KDF Schemes" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_KDF_SCHEME_MGF1_MarshalUnmarshal(
    TPMS_KDF_SCHEME_MGF1* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_KDF_SCHEME_KDF2_MarshalUnmarshal(
    TPMS_KDF_SCHEME_KDF2* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_KDF_SCHEME_KDF1_SP800_56A_MarshalUnmarshal(
    TPMS_KDF_SCHEME_KDF1_SP800_56A* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_KDF_SCHEME_KDF1_SP800_108_MarshalUnmarshal(
    TPMS_KDF_SCHEME_KDF1_SP800_108* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SCHEME_HASH_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMU_KDF_SCHEME Union" (Part 2: Structures)
TPM_RC TPMU_KDF_SCHEME_MarshalUnmarshal(TPMU_KDF_SCHEME* target,
                                        BYTE**           buffer,
                                        INT32*           size,
                                        BOOL             marshal,
                                        TPM_ALG_ID       selector);

// Table "Definition of TPMT_KDF_SCHEME Structure" (Part 2: Structures)
TPM_RC TPMT_KDF_SCHEME_Plus_MarshalUnmarshal(
    TPMT_KDF_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_KDF_SCHEME_MarshalUnmarshal(
    TPMT_KDF_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_KDF_SCHEME_FlaggedMarshalUnmarshal(
    TPMT_KDF_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_KDF_SCHEME_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_KDF_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMU_RSA_SCHEME Union" (Part 2: Structures)
TPM_RC TPMU_RSA_SCHEME_MarshalUnmarshal(TPMU_RSA_SCHEME* target,
                                        BYTE**           buffer,
                                        INT32*           size,
                                        BOOL             marshal,
                                        TPM_ALG_ID       selector);

// Table "Definition of TPMU_ECC_SCHEME Union" (Part 2: Structures)
TPM_RC TPMU_ECC_SCHEME_MarshalUnmarshal(TPMU_ECC_SCHEME* target,
                                        BYTE**           buffer,
                                        INT32*           size,
                                        BOOL             marshal,
                                        TPM_ALG_ID       selector);

// Table "Definition of TPMI_ALG_RSA_SCHEME Type" (Part 2: Structures)
TPM_RC TPMI_ALG_RSA_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_RSA_SCHEME_MarshalUnmarshal(
    TPMI_ALG_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_RSA_SCHEME_FlaggedMarshalUnmarshal(
    TPMI_ALG_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_RSA_SCHEME_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_RSA_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMT_RSA_SCHEME Structure" (Part 2: Structures)
TPM_RC TPMT_RSA_SCHEME_Plus_MarshalUnmarshal(
    TPMT_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_RSA_SCHEME_MarshalUnmarshal(
    TPMT_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_RSA_SCHEME_FlaggedMarshalUnmarshal(
    TPMT_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_RSA_SCHEME_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_RSA_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ALG_RSA_DECRYPT Type" (Part 2: Structures)
TPM_RC TPMI_ALG_RSA_DECRYPT_Plus_MarshalUnmarshal(
    TPMI_ALG_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_RSA_DECRYPT_MarshalUnmarshal(
    TPMI_ALG_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_RSA_DECRYPT_FlaggedMarshalUnmarshal(
    TPMI_ALG_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_RSA_DECRYPT_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_RSA_DECRYPT_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMT_RSA_DECRYPT Structure" (Part 2: Structures)
TPM_RC TPMT_RSA_DECRYPT_Plus_MarshalUnmarshal(
    TPMT_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_RSA_DECRYPT_MarshalUnmarshal(
    TPMT_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_RSA_DECRYPT_FlaggedMarshalUnmarshal(
    TPMT_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_RSA_DECRYPT_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_RSA_DECRYPT_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPM2B_PUBLIC_KEY_RSA Structure" (Part 2: Structures)
TPM_RC TPM2B_PUBLIC_KEY_RSA_MarshalUnmarshal(
    TPM2B_PUBLIC_KEY_RSA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_RSA_KEY_BITS Type" (Part 2: Structures)
TPM_RC TPMI_RSA_KEY_BITS_MarshalUnmarshal(
    TPMI_RSA_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_PRIVATE_KEY_RSA Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_PRIVATE_KEY_RSA_MarshalUnmarshal(
    TPM2B_PRIVATE_KEY_RSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(RSA_PRIVATE_SIZE <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, RSA_PRIVATE_SIZE);
}

// Table "Definition of TPM2B_ECC_PARAMETER Structure" (Part 2: Structures)
TPM_RC TPM2B_ECC_PARAMETER_MarshalUnmarshal(
    TPM2B_ECC_PARAMETER* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_ECC_POINT Structure" (Part 2: Structures)
TPM_RC TPMS_ECC_POINT_MarshalUnmarshal(
    TPMS_ECC_POINT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_ECC_POINT Structure" (Part 2: Structures)
TPM_RC TPM2B_ECC_POINT_MarshalUnmarshal(
    TPM2B_ECC_POINT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_ALG_ECC_SCHEME Type" (Part 2: Structures)
TPM_RC TPMI_ALG_ECC_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ALG_ECC_SCHEME_MarshalUnmarshal(
    TPMI_ALG_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ALG_ECC_SCHEME_FlaggedMarshalUnmarshal(
    TPMI_ALG_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ALG_ECC_SCHEME_Plus_MarshalUnmarshal(
            target, buffer, size, marshal);
    }
    return TPMI_ALG_ECC_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMI_ECC_CURVE Type" (Part 2: Structures)
TPM_RC TPMI_ECC_CURVE_Plus_MarshalUnmarshal(
    TPMI_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMI_ECC_CURVE_MarshalUnmarshal(
    TPMI_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMI_ECC_CURVE_FlaggedMarshalUnmarshal(
    TPMI_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMI_ECC_CURVE_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMI_ECC_CURVE_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMT_ECC_SCHEME Structure" (Part 2: Structures)
TPM_RC TPMT_ECC_SCHEME_Plus_MarshalUnmarshal(
    TPMT_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_ECC_SCHEME_MarshalUnmarshal(
    TPMT_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_ECC_SCHEME_FlaggedMarshalUnmarshal(
    TPMT_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_ECC_SCHEME_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_ECC_SCHEME_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMS_ALGORITHM_DETAIL_ECC Structure" (Part 2: Structures)
TPM_RC TPMS_ALGORITHM_DETAIL_ECC_MarshalUnmarshal(
    TPMS_ALGORITHM_DETAIL_ECC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_SIGNATURE_RSA Structure" (Part 2: Structures)
TPM_RC TPMS_SIGNATURE_RSA_MarshalUnmarshal(
    TPMS_SIGNATURE_RSA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of Types for (RSA) Signature" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_SIGNATURE_RSASSA_MarshalUnmarshal(
    TPMS_SIGNATURE_RSASSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SIGNATURE_RSA_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIGNATURE_RSAPSS_MarshalUnmarshal(
    TPMS_SIGNATURE_RSAPSS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SIGNATURE_RSA_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMS_SIGNATURE_ECC Structure" (Part 2: Structures)
TPM_RC TPMS_SIGNATURE_ECC_MarshalUnmarshal(
    TPMS_SIGNATURE_ECC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of Types for (ECC) TPMS_SIGNATURE_ECC" (Part 2: Structures)
TPM_INLINE TPM_RC TPMS_SIGNATURE_ECDSA_MarshalUnmarshal(
    TPMS_SIGNATURE_ECDSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SIGNATURE_ECC_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIGNATURE_ECDAA_MarshalUnmarshal(
    TPMS_SIGNATURE_ECDAA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SIGNATURE_ECC_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIGNATURE_SM2_MarshalUnmarshal(
    TPMS_SIGNATURE_SM2* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SIGNATURE_ECC_MarshalUnmarshal(target, buffer, size, marshal);
}
TPM_INLINE TPM_RC TPMS_SIGNATURE_ECSCHNORR_MarshalUnmarshal(
    TPMS_SIGNATURE_ECSCHNORR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPMS_SIGNATURE_ECC_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMU_SIGNATURE Union" (Part 2: Structures)
TPM_RC TPMU_SIGNATURE_MarshalUnmarshal(TPMU_SIGNATURE* target,
                                       BYTE**          buffer,
                                       INT32*          size,
                                       BOOL            marshal,
                                       TPM_ALG_ID      selector);

// Table "Definition of TPMT_SIGNATURE Structure" (Part 2: Structures)
TPM_RC TPMT_SIGNATURE_Plus_MarshalUnmarshal(
    TPMT_SIGNATURE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_SIGNATURE_MarshalUnmarshal(
    TPMT_SIGNATURE* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_SIGNATURE_FlaggedMarshalUnmarshal(
    TPMT_SIGNATURE* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_SIGNATURE_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_SIGNATURE_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPMU_ENCRYPTED_SECRET Union" (Part 2: Structures)
TPM_RC TPMU_ENCRYPTED_SECRET_MarshalUnmarshal(TPMU_ENCRYPTED_SECRET* target,
                                              BYTE**                 buffer,
                                              INT32*                 size,
                                              BOOL                   marshal,
                                              TPM_ALG_ID             selector);

// Table "Definition of TPM2B_ENCRYPTED_SECRET Structure" (Part 2: Structures)
TPM_RC TPM2B_ENCRYPTED_SECRET_MarshalUnmarshal(
    TPM2B_ENCRYPTED_SECRET* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMI_ALG_PUBLIC Type" (Part 2: Structures)
TPM_RC TPMI_ALG_PUBLIC_MarshalUnmarshal(
    TPMI_ALG_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_PUBLIC_ID Union" (Part 2: Structures)
TPM_RC TPMU_PUBLIC_ID_MarshalUnmarshal(TPMU_PUBLIC_ID* target,
                                       BYTE**          buffer,
                                       INT32*          size,
                                       BOOL            marshal,
                                       TPM_ALG_ID      selector);

// Table "Definition of TPMS_KEYEDHASH_PARMS Structure" (Part 2: Structures)
TPM_RC TPMS_KEYEDHASH_PARMS_MarshalUnmarshal(
    TPMS_KEYEDHASH_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_RSA_PARMS Structure" (Part 2: Structures)
TPM_RC TPMS_RSA_PARMS_MarshalUnmarshal(
    TPMS_RSA_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_ECC_PARMS Structure" (Part 2: Structures)
TPM_RC TPMS_ECC_PARMS_MarshalUnmarshal(
    TPMS_ECC_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_PUBLIC_PARMS Union" (Part 2: Structures)
TPM_RC TPMU_PUBLIC_PARMS_MarshalUnmarshal(TPMU_PUBLIC_PARMS* target,
                                          BYTE**             buffer,
                                          INT32*             size,
                                          BOOL               marshal,
                                          TPM_ALG_ID         selector);

// Table "Definition of TPMT_PUBLIC_PARMS Structure" (Part 2: Structures)
TPM_RC TPMT_PUBLIC_PARMS_MarshalUnmarshal(
    TPMT_PUBLIC_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMT_PUBLIC Structure" (Part 2: Structures)
TPM_RC TPMT_PUBLIC_Plus_MarshalUnmarshal(
    TPMT_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPMT_PUBLIC_MarshalUnmarshal(
    TPMT_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPMT_PUBLIC_FlaggedMarshalUnmarshal(
    TPMT_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPMT_PUBLIC_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPMT_PUBLIC_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPM2B_PUBLIC Structure" (Part 2: Structures)
TPM_RC TPM2B_PUBLIC_Plus_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_RC TPM2B_PUBLIC_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

TPM_INLINE TPM_RC TPM2B_PUBLIC_FlaggedMarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag)
{
    if(flag)
    {
        return TPM2B_PUBLIC_Plus_MarshalUnmarshal(target, buffer, size, marshal);
    }
    return TPM2B_PUBLIC_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPM2B_TEMPLATE Structure" (Part 2: Structures)
TPM_RC TPM2B_TEMPLATE_MarshalUnmarshal(
    TPM2B_TEMPLATE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_PRIVATE_VENDOR_SPECIFIC Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_PRIVATE_VENDOR_SPECIFIC_MarshalUnmarshal(
    TPM2B_PRIVATE_VENDOR_SPECIFIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(PRIVATE_VENDOR_SPECIFIC_BYTES <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, PRIVATE_VENDOR_SPECIFIC_BYTES);
}

// Table "Definition of TPMU_SENSITIVE_COMPOSITE Union" (Part 2: Structures)
TPM_RC TPMU_SENSITIVE_COMPOSITE_MarshalUnmarshal(TPMU_SENSITIVE_COMPOSITE* target,
                                                 BYTE**                    buffer,
                                                 INT32*                    size,
                                                 BOOL                      marshal,
                                                 TPM_ALG_ID                selector);

// Table "Definition of TPMT_SENSITIVE Structure" (Part 2: Structures)
TPM_RC TPMT_SENSITIVE_MarshalUnmarshal(
    TPMT_SENSITIVE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_SENSITIVE Structure" (Part 2: Structures)
TPM_RC TPM2B_SENSITIVE_MarshalUnmarshal(
    TPM2B_SENSITIVE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_PRIVATE Structure" (Part 2: Structures)
TPM_RC TPM2B_PRIVATE_MarshalUnmarshal(
    TPM2B_PRIVATE* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_ID_OBJECT Structure" (Part 2: Structures)
TPM_RC TPM2B_ID_OBJECT_MarshalUnmarshal(
    TPM2B_ID_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM_NT Constants" (Part 2: Structures)
// Table "Definition of TPMS_NV_PIN_COUNTER_PARAMETERS Structure" (Part 2: Structures)
TPM_RC TPMS_NV_PIN_COUNTER_PARAMETERS_MarshalUnmarshal(
    TPMS_NV_PIN_COUNTER_PARAMETERS* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_NV Bits" (Part 2: Structures)
TPM_RC TPMA_NV_MarshalUnmarshal(
    TPMA_NV* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMA_NV_EXP Bits" (Part 2: Structures)
TPM_RC TPMA_NV_EXP_MarshalUnmarshal(
    TPMA_NV_EXP* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_NV_PUBLIC Structure" (Part 2: Structures)
TPM_RC TPMS_NV_PUBLIC_MarshalUnmarshal(
    TPMS_NV_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_NV_PUBLIC Structure" (Part 2: Structures)
TPM_RC TPM2B_NV_PUBLIC_MarshalUnmarshal(
    TPM2B_NV_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_NV_PUBLIC_EXP_ATTR Structure" (Part 2: Structures)
TPM_RC TPMS_NV_PUBLIC_EXP_ATTR_MarshalUnmarshal(
    TPMS_NV_PUBLIC_EXP_ATTR* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMU_NV_PUBLIC_2 Union" (Part 2: Structures)
TPM_RC TPMU_NV_PUBLIC_2_MarshalUnmarshal(TPMU_NV_PUBLIC_2* target,
                                         BYTE**            buffer,
                                         INT32*            size,
                                         BOOL              marshal,
                                         TPM_HT            selector);

// Table "Definition of TPMT_NV_PUBLIC_2 Structure" (Part 2: Structures)
TPM_RC TPMT_NV_PUBLIC_2_MarshalUnmarshal(
    TPMT_NV_PUBLIC_2* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_NV_PUBLIC_2 Structure" (Part 2: Structures)
TPM_RC TPM2B_NV_PUBLIC_2_MarshalUnmarshal(
    TPM2B_NV_PUBLIC_2* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_CONTEXT_SENSITIVE Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_CONTEXT_SENSITIVE_MarshalUnmarshal(
    TPM2B_CONTEXT_SENSITIVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_CONTEXT_SIZE <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_CONTEXT_SIZE);
}

// Table "Definition of TPMS_CONTEXT_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_CONTEXT_DATA_MarshalUnmarshal(
    TPMS_CONTEXT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_CONTEXT_DATA Structure" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_CONTEXT_DATA_MarshalUnmarshal(
    TPM2B_CONTEXT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMS_CONTEXT_DATA) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMS_CONTEXT_DATA));
}

// Table "Definition of TPMS_CONTEXT Structure" (Part 2: Structures)
TPM_RC TPMS_CONTEXT_MarshalUnmarshal(
    TPMS_CONTEXT* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPMS_CREATION_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_CREATION_DATA_MarshalUnmarshal(
    TPMS_CREATION_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// Table "Definition of TPM2B_CREATION_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_CREATION_DATA_MarshalUnmarshal(
    TPM2B_CREATION_DATA* target, BYTE** buffer, INT32* size, BOOL marshal);

// For structures that unmarshals/marshals an array, the code calls an
// un/marshaling function to process the array of the defined type.
// This section contains the functions that perform that operation
// Array Unmarshal/Marshal for BYTE
TPM_RC BYTE_Array_MarshalUnmarshal(
    BYTE* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Unmarshal and Marshal for TPM_ALG_ID
TPM_RC TPM_ALG_ID_Array_MarshalUnmarshal(
    TPM_ALG_ID* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Unmarshal and Marshal for TPM_CC
TPM_RC TPM_CC_Array_MarshalUnmarshal(
    TPM_CC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Marshal for TPM_ECC_CURVE
#if ALG_ECC
TPM_RC TPM_ECC_CURVE_Array_MarshalUnmarshal(
    TPM_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);
#else  // ALG_ECC
#  define TPM_ECC_CURVE_Array_Marshal UNIMPLEMENTED_Marshal
#endif  // ALG_ECC

// Array Marshal for TPM_HANDLE
TPM_RC TPM_HANDLE_Array_MarshalUnmarshal(
    TPM_HANDLE* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Unmarshal and Marshal for TPM2B_DIGEST
TPM_RC TPM2B_DIGEST_Array_MarshalUnmarshal(
    TPM2B_DIGEST* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Unmarshal and Marshal for TPM2B_VENDOR_PROPERTY
TPM_RC TPM2B_VENDOR_PROPERTY_Array_MarshalUnmarshal(TPM2B_VENDOR_PROPERTY* target,
                                                    BYTE**                 buffer,
                                                    INT32*                 size,
                                                    BOOL                   marshal,
                                                    INT32                  count);

// Array Marshal for TPMA_CC
TPM_RC TPMA_CC_Array_MarshalUnmarshal(
    TPMA_CC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Marshal for TPMS_ACT_DATA
TPM_RC TPMS_ACT_DATA_Array_MarshalUnmarshal(
    TPMS_ACT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Marshal for TPMS_ALG_PROPERTY
TPM_RC TPMS_ALG_PROPERTY_Array_MarshalUnmarshal(
    TPMS_ALG_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

// Array Unmarshal and Marshal for TPMS_PCR_SELECTION
TPM_RC TPMS_PCR_SELECTION_Array_MarshalUnmarshal(TPMS_PCR_SELECTION* target,
                                                 BYTE**              buffer,
                                                 INT32*              size,
                                                 BOOL                marshal,
                                                 INT32               count);

// Array Marshal for TPMS_TAGGED_PCR_SELECT
TPM_RC TPMS_TAGGED_PCR_SELECT_Array_MarshalUnmarshal(TPMS_TAGGED_PCR_SELECT* target,
                                                     BYTE**                  buffer,
                                                     INT32*                  size,
                                                     BOOL                    marshal,
                                                     INT32                   count);

// Array Marshal for TPMS_TAGGED_POLICY
TPM_RC TPMS_TAGGED_POLICY_Array_MarshalUnmarshal(TPMS_TAGGED_POLICY* target,
                                                 BYTE**              buffer,
                                                 INT32*              size,
                                                 BOOL                marshal,
                                                 INT32               count);

// Array Marshal for TPMS_TAGGED_PROPERTY
TPM_RC TPMS_TAGGED_PROPERTY_Array_MarshalUnmarshal(TPMS_TAGGED_PROPERTY* target,
                                                   BYTE**                buffer,
                                                   INT32*                size,
                                                   BOOL                  marshal,
                                                   INT32                 count);

// Array Unmarshal and Marshal for TPMT_HA
TPM_RC TPMT_HA_Array_Plus_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

TPM_RC TPMT_HA_Array_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

TPM_INLINE TPM_RC TPMT_HA_Array_FlaggedMarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal, BOOL flag, INT32 count)
{
    if(flag)
    {
        return TPMT_HA_Array_Plus_MarshalUnmarshal(
            target, buffer, size, marshal, count);
    }
    return TPMT_HA_Array_MarshalUnmarshal(target, buffer, size, marshal, count);
}

#if SEC_CHANNEL_SUPPORT
// Array Marshal for TPM2B_PUBLIC
TPM_RC TPM2B_PUBLIC_Array_Plus_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

TPM_RC TPM2B_PUBLIC_Array_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count);

TPM_INLINE
TPM_RC TPM2B_PUBLIC_Array_FlaggedMarshalUnmarshal(TPM2B_PUBLIC* target,
                                                  BYTE**        buffer,
                                                  INT32*        size,
                                                  BOOL          marshal,
                                                  BOOL          flag,
                                                  INT32         count)
{
    if(flag)
    {
        return TPM2B_PUBLIC_Array_Plus_MarshalUnmarshal(
            target, buffer, size, marshal, count);
    }
    return TPM2B_PUBLIC_Array_MarshalUnmarshal(target, buffer, size, marshal, count);
}

// Array Marshal for TPMS_SPDM_SESSION_INFO
TPM_RC TPMS_SPDM_SESSION_INFO_Array_MarshalUnmarshal(TPMS_SPDM_SESSION_INFO* target,
                                                     BYTE**                  buffer,
                                                     INT32*                  size,
                                                     BOOL                    marshal,
                                                     INT32                   count);
#endif  // SEC_CHANNEL_SUPPORT

#endif  // _MARSHAL_INNER_H_
