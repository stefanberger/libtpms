// SPDX-License-Identifier: BSD-2-Clause

#ifndef _MARSHAL_FP_H_
#define _MARSHAL_FP_H_

#include "Tpm.h" // libtpms added
#include <tpm_public/BaseTypes.h>

// Table "Definition of Base Types" (Part 2: Structures)
//   UINT8 definition
TPM_RC
UINT8_Unmarshal(UINT8* target, BYTE** buffer, INT32* size);
TPM_RC UINT8_Marshal(UINT8* source, BYTE** buffer, INT32* size);

//   BYTE definition
TPM_INLINE TPM_RC BYTE_Unmarshal(BYTE* target, BYTE** buffer, INT32* size)
{
    return UINT8_Unmarshal((UINT8*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC BYTE_Marshal(BYTE* source, BYTE** buffer, INT32* size)
{
    return UINT8_Marshal((UINT8*)(source), (buffer), (size));
}

//   INT8 definition
TPM_INLINE TPM_RC INT8_Unmarshal(INT8* target, BYTE** buffer, INT32* size)
{
    return UINT8_Unmarshal((UINT8*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC INT8_Marshal(INT8* source, BYTE** buffer, INT32* size)
{
    return UINT8_Marshal((UINT8*)(source), (buffer), (size));
}

//   UINT16 definition
TPM_RC
UINT16_Unmarshal(UINT16* target, BYTE** buffer, INT32* size);
TPM_RC UINT16_Marshal(UINT16* source, BYTE** buffer, INT32* size);

//   INT16 definition
TPM_INLINE TPM_RC INT16_Unmarshal(INT16* target, BYTE** buffer, INT32* size)
{
    return UINT16_Unmarshal((UINT16*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC INT16_Marshal(INT16* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}

//   UINT32 definition
TPM_RC
UINT32_Unmarshal(UINT32* target, BYTE** buffer, INT32* size);
TPM_RC UINT32_Marshal(UINT32* source, BYTE** buffer, INT32* size);

//   INT32 definition
TPM_INLINE TPM_RC INT32_Unmarshal(INT32* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC INT32_Marshal(INT32* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

//   UINT64 definition
TPM_RC
UINT64_Unmarshal(UINT64* target, BYTE** buffer, INT32* size);
TPM_RC UINT64_Marshal(UINT64* source, BYTE** buffer, INT32* size);

//   INT64 definition
TPM_INLINE TPM_RC INT64_Unmarshal(INT64* target, BYTE** buffer, INT32* size)
{
    return UINT64_Unmarshal((UINT64*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC INT64_Marshal(INT64* source, BYTE** buffer, INT32* size)
{
    return UINT64_Marshal((UINT64*)(source), (buffer), (size));
}

// Table "Definition of Types for Documentation Clarity" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_ALGORITHM_ID_Unmarshal(
    TPM_ALGORITHM_ID* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_ALGORITHM_ID_Marshal(
    TPM_ALGORITHM_ID* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_AUTHORIZATION_SIZE_Unmarshal(
    TPM_AUTHORIZATION_SIZE* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_AUTHORIZATION_SIZE_Marshal(
    TPM_AUTHORIZATION_SIZE* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_KEY_BITS_Unmarshal(
    TPM_KEY_BITS* target, BYTE** buffer, INT32* size)
{
    return UINT16_Unmarshal((UINT16*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_KEY_BITS_Marshal(
    TPM_KEY_BITS* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_KEY_SIZE_Unmarshal(
    TPM_KEY_SIZE* target, BYTE** buffer, INT32* size)
{
    return UINT16_Unmarshal((UINT16*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_KEY_SIZE_Marshal(
    TPM_KEY_SIZE* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_MODIFIER_INDICATOR_Unmarshal(
    TPM_MODIFIER_INDICATOR* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_MODIFIER_INDICATOR_Marshal(
    TPM_MODIFIER_INDICATOR* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_PARAMETER_SIZE_Unmarshal(
    TPM_PARAMETER_SIZE* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_PARAMETER_SIZE_Marshal(
    TPM_PARAMETER_SIZE* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_CONSTANTS32 Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_CONSTANTS32_Marshal(
    TPM_CONSTANTS32* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_ALG_ID Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_ALG_ID_Unmarshal(TPM_ALG_ID* target, BYTE** buffer, INT32* size)
{
    return UINT16_Unmarshal((UINT16*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_ALG_ID_Marshal(TPM_ALG_ID* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}

// Table "Definition of TPM_ECC_CURVE Constants" (Part 2: Structures)
TPM_RC
TPM_ECC_CURVE_Unmarshal(TPM_ECC_CURVE* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPM_ECC_CURVE_Marshal(
    TPM_ECC_CURVE* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}

// Table "Definition of TPM_CC Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_CC_Unmarshal(TPM_CC* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_CC_Marshal(TPM_CC* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_RC Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_RC_Marshal(TPM_RC* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_CLOCK_ADJUST Constants" (Part 2: Structures)
TPM_RC
TPM_CLOCK_ADJUST_Unmarshal(TPM_CLOCK_ADJUST* target, BYTE** buffer, INT32* size);

// Table "Definition of TPM_EO Constants" (Part 2: Structures)
TPM_RC
TPM_EO_Unmarshal(TPM_EO* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPM_EO_Marshal(TPM_EO* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}

// Table "Definition of TPM_ST Constants" (Part 2: Structures)
#if 0   // use libtpms implementation
TPM_INLINE TPM_RC TPM_ST_Unmarshal(TPM_ST* target, BYTE** buffer, INT32* size)
{
    return UINT16_Unmarshal((UINT16*)(target), (buffer), (size));
}
#else
TPM_RC TPM_ST_Unmarshal(TPM_ST* target, BYTE** buffer, INT32* size);
#endif
TPM_INLINE TPM_RC TPM_ST_Marshal(TPM_ST* source, BYTE** buffer, INT32* size)
{
    return UINT16_Marshal((UINT16*)(source), (buffer), (size));
}

// Table "Definition of TPM_SU Constants" (Part 2: Structures)
TPM_RC
TPM_SU_Unmarshal(TPM_SU* target, BYTE** buffer, INT32* size);

// Table "Definition of TPM_SE Constants" (Part 2: Structures)
TPM_RC
TPM_SE_Unmarshal(TPM_SE* target, BYTE** buffer, INT32* size);

// Table "Definition of TPM_CAP Constants" (Part 2: Structures)
TPM_RC
TPM_CAP_Unmarshal(TPM_CAP* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPM_CAP_Marshal(TPM_CAP* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_PT Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_PT_Unmarshal(TPM_PT* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_PT_Marshal(TPM_PT* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_PT_PCR Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_PT_PCR_Unmarshal(TPM_PT_PCR* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_PT_PCR_Marshal(TPM_PT_PCR* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_PS Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_PS_Marshal(TPM_PS* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of Types for Handles" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_HANDLE_Unmarshal(TPM_HANDLE* target, BYTE** buffer, INT32* size)
{
    return UINT32_Unmarshal((UINT32*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_HANDLE_Marshal(TPM_HANDLE* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPM_HT Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_HT_Unmarshal(TPM_HT* target, BYTE** buffer, INT32* size)
{
    return UINT8_Unmarshal((UINT8*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_HT_Marshal(TPM_HT* source, BYTE** buffer, INT32* size)
{
    return UINT8_Marshal((UINT8*)(source), (buffer), (size));
}

// Table "Definition of TPM_RH Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_RH_Unmarshal(TPM_RH* target, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Unmarshal((TPM_HANDLE*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_RH_Marshal(TPM_RH* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPM_HC Constants" (Part 2: Structures)
TPM_INLINE TPM_RC TPM_HC_Unmarshal(TPM_HC* target, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Unmarshal((TPM_HANDLE*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM_HC_Marshal(TPM_HC* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMA_ALGORITHM Bits" (Part 2: Structures)
TPM_RC
TPMA_ALGORITHM_Unmarshal(TPMA_ALGORITHM* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMA_ALGORITHM_Marshal(
    TPMA_ALGORITHM* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_OBJECT Bits" (Part 2: Structures)
TPM_RC
TPMA_OBJECT_Unmarshal(TPMA_OBJECT* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMA_OBJECT_Marshal(TPMA_OBJECT* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_SESSION Bits" (Part 2: Structures)
TPM_RC
TPMA_SESSION_Unmarshal(TPMA_SESSION* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMA_SESSION_Marshal(
    TPMA_SESSION* source, BYTE** buffer, INT32* size)
{
    return UINT8_Marshal((UINT8*)(source), (buffer), (size));
}

// Table "Definition of TPMA_LOCALITY Bits" (Part 2: Structures)
TPM_INLINE TPM_RC TPMA_LOCALITY_Unmarshal(
    TPMA_LOCALITY* target, BYTE** buffer, INT32* size)
{
    return UINT8_Unmarshal((UINT8*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPMA_LOCALITY_Marshal(
    TPMA_LOCALITY* source, BYTE** buffer, INT32* size)
{
    return UINT8_Marshal((UINT8*)(source), (buffer), (size));
}

// Table "Definition of TPMA_PERMANENT Bits" (Part 2: Structures)
TPM_INLINE TPM_RC TPMA_PERMANENT_Marshal(
    TPMA_PERMANENT* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_STARTUP_CLEAR Bits" (Part 2: Structures)
TPM_INLINE TPM_RC TPMA_STARTUP_CLEAR_Marshal(
    TPMA_STARTUP_CLEAR* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_MEMORY Bits" (Part 2: Structures)
TPM_INLINE TPM_RC TPMA_MEMORY_Marshal(TPMA_MEMORY* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_CC Bits" (Part 2: Structures)
TPM_INLINE TPM_RC TPMA_CC_Marshal(TPMA_CC* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_MODES Bits" (Part 2: Structures)
TPM_INLINE TPM_RC TPMA_MODES_Marshal(TPMA_MODES* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMA_ACT Bits" (Part 2: Structures)
TPM_RC
TPMA_ACT_Unmarshal(TPMA_ACT* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMA_ACT_Marshal(TPMA_ACT* source, BYTE** buffer, INT32* size)
{
    return UINT32_Marshal((UINT32*)(source), (buffer), (size));
}

// Table "Definition of TPMI_YES_NO Type" (Part 2: Structures)
TPM_RC
TPMI_YES_NO_Unmarshal(TPMI_YES_NO* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_YES_NO_Marshal(TPMI_YES_NO* source, BYTE** buffer, INT32* size)
{
    return BYTE_Marshal((BYTE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_DH_OBJECT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_OBJECT_Unmarshal(
    TPMI_DH_OBJECT* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_DH_OBJECT_Marshal(
    TPMI_DH_OBJECT* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_DH_PARENT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_PARENT_Unmarshal(TPMI_DH_PARENT* target, BYTE** buffer, INT32* size, BOOL allowNull);
TPM_INLINE TPM_RC TPMI_DH_PARENT_Marshal(
    TPMI_DH_PARENT* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_DH_PERSISTENT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_PERSISTENT_Unmarshal(TPMI_DH_PERSISTENT* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_DH_PERSISTENT_Marshal(
    TPMI_DH_PERSISTENT* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_DH_ENTITY Type" (Part 2: Structures)
TPM_RC
TPMI_DH_ENTITY_Unmarshal(
    TPMI_DH_ENTITY* target, BYTE** buffer, INT32* size, BOOL flag);

// Table "Definition of TPMI_DH_PCR Type" (Part 2: Structures)
TPM_RC
TPMI_DH_PCR_Unmarshal(TPMI_DH_PCR* target, BYTE** buffer, INT32* size, BOOL flag);

// Table "Definition of TPMI_SH_AUTH_SESSION Type" (Part 2: Structures)
TPM_RC
TPMI_SH_AUTH_SESSION_Unmarshal(
    TPMI_SH_AUTH_SESSION* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_SH_AUTH_SESSION_Marshal(
    TPMI_SH_AUTH_SESSION* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_SH_HMAC Type" (Part 2: Structures)
TPM_RC
TPMI_SH_HMAC_Unmarshal(TPMI_SH_HMAC* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_SH_HMAC_Marshal(
    TPMI_SH_HMAC* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_SH_POLICY Type" (Part 2: Structures)
TPM_RC
TPMI_SH_POLICY_Unmarshal(TPMI_SH_POLICY* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_SH_POLICY_Marshal(
    TPMI_SH_POLICY* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_DH_CONTEXT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_CONTEXT_Unmarshal(TPMI_DH_CONTEXT* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_DH_CONTEXT_Marshal(
    TPMI_DH_CONTEXT* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_DH_SAVED Type" (Part 2: Structures)
TPM_RC
TPMI_DH_SAVED_Unmarshal(TPMI_DH_SAVED* target, BYTE** buffer, INT32* size, BOOL allowNull);
TPM_INLINE TPM_RC TPMI_DH_SAVED_Marshal(
    TPMI_DH_SAVED* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_HIERARCHY Type" (Part 2: Structures)
TPM_RC
TPMI_RH_HIERARCHY_Unmarshal(TPMI_RH_HIERARCHY* target, BYTE** buffer, INT32* size, BOOL allowNull);
TPM_INLINE TPM_RC TPMI_RH_HIERARCHY_Marshal(
    TPMI_RH_HIERARCHY* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_ENABLES Type" (Part 2: Structures)
TPM_RC
TPMI_RH_ENABLES_Unmarshal(
    TPMI_RH_ENABLES* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_RH_ENABLES_Marshal(
    TPMI_RH_ENABLES* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_HIERARCHY_AUTH Type" (Part 2: Structures)
TPM_RC
TPMI_RH_HIERARCHY_AUTH_Unmarshal(
    TPMI_RH_HIERARCHY_AUTH* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_HIERARCHY_POLICY Type" (Part 2: Structures)
TPM_RC
TPMI_RH_HIERARCHY_POLICY_Unmarshal(
    TPMI_RH_HIERARCHY_POLICY* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_BASE_HIERARCHY Type" (Part 2: Structures)
TPM_RC
TPMI_RH_BASE_HIERARCHY_Unmarshal(
    TPMI_RH_BASE_HIERARCHY* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_RH_BASE_HIERARCHY_Marshal(
    TPMI_RH_BASE_HIERARCHY* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_PLATFORM Type" (Part 2: Structures)
TPM_RC
TPMI_RH_PLATFORM_Unmarshal(TPMI_RH_PLATFORM* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_OWNER Type" (Part 2: Structures)
TPM_RC
TPMI_RH_OWNER_Unmarshal(TPMI_RH_OWNER* target, BYTE** buffer, INT32* size, BOOL flag);

// Table "Definition of TPMI_RH_ENDORSEMENT Type" (Part 2: Structures)
TPM_RC
TPMI_RH_ENDORSEMENT_Unmarshal(
    TPMI_RH_ENDORSEMENT* target, BYTE** buffer, INT32* size, BOOL flag);

// Table "Definition of TPMI_RH_PROVISION Type" (Part 2: Structures)
TPM_RC
TPMI_RH_PROVISION_Unmarshal(TPMI_RH_PROVISION* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_CLEAR Type" (Part 2: Structures)
TPM_RC
TPMI_RH_CLEAR_Unmarshal(TPMI_RH_CLEAR* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_NV_AUTH Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_AUTH_Unmarshal(TPMI_RH_NV_AUTH* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_LOCKOUT Type" (Part 2: Structures)
TPM_RC
TPMI_RH_LOCKOUT_Unmarshal(TPMI_RH_LOCKOUT* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_NV_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_INDEX_Unmarshal(TPMI_RH_NV_INDEX* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_RH_NV_INDEX_Marshal(
    TPMI_RH_NV_INDEX* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_NV_DEFINED_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_DEFINED_INDEX_Unmarshal(
    TPMI_RH_NV_DEFINED_INDEX* target, BYTE** buffer, INT32* size);

// Table "Definition of TPMI_RH_NV_LEGACY_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_LEGACY_INDEX_Unmarshal(
    TPMI_RH_NV_LEGACY_INDEX* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_RH_NV_LEGACY_INDEX_Marshal(
    TPMI_RH_NV_LEGACY_INDEX* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_NV_EXP_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_EXP_INDEX_Unmarshal(
    TPMI_RH_NV_EXP_INDEX* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_RH_NV_EXP_INDEX_Marshal(
    TPMI_RH_NV_EXP_INDEX* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_RH_ACT Type" (Part 2: Structures)
TPM_RC
TPMI_RH_ACT_Unmarshal(TPMI_RH_ACT* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_RH_ACT_Marshal(TPMI_RH_ACT* source, BYTE** buffer, INT32* size)
{
    return TPM_HANDLE_Marshal((TPM_HANDLE*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_HASH Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_HASH_Unmarshal(TPMI_ALG_HASH* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_HASH_Marshal(
    TPMI_ALG_HASH* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_SYM Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SYM_Unmarshal(TPMI_ALG_SYM* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_SYM_Marshal(
    TPMI_ALG_SYM* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_SYM_OBJECT Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SYM_OBJECT_Unmarshal(
    TPMI_ALG_SYM_OBJECT* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_SYM_OBJECT_Marshal(
    TPMI_ALG_SYM_OBJECT* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_SYM_MODE Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SYM_MODE_Unmarshal(
    TPMI_ALG_SYM_MODE* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_SYM_MODE_Marshal(
    TPMI_ALG_SYM_MODE* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_KDF Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_KDF_Unmarshal(TPMI_ALG_KDF* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_KDF_Marshal(
    TPMI_ALG_KDF* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_SIG_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SIG_SCHEME_Unmarshal(
    TPMI_ALG_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_SIG_SCHEME_Marshal(
    TPMI_ALG_SIG_SCHEME* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ECC_KEY_EXCHANGE Type" (Part 2: Structures)
TPM_RC
TPMI_ECC_KEY_EXCHANGE_Unmarshal(
    TPMI_ECC_KEY_EXCHANGE* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ECC_KEY_EXCHANGE_Marshal(
    TPMI_ECC_KEY_EXCHANGE* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ST_COMMAND_TAG Type" (Part 2: Structures)
TPM_RC
TPMI_ST_COMMAND_TAG_Unmarshal(
    TPMI_ST_COMMAND_TAG* target, BYTE** buffer, INT32* size);
TPM_INLINE TPM_RC TPMI_ST_COMMAND_TAG_Marshal(
    TPMI_ST_COMMAND_TAG* source, BYTE** buffer, INT32* size)
{
    return TPM_ST_Marshal((TPM_ST*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_MAC_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_MAC_SCHEME_Unmarshal(
    TPMI_ALG_MAC_SCHEME* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_MAC_SCHEME_Marshal(
    TPMI_ALG_MAC_SCHEME* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMI_ALG_CIPHER_MODE Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_CIPHER_MODE_Unmarshal(
    TPMI_ALG_CIPHER_MODE* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_INLINE TPM_RC TPMI_ALG_CIPHER_MODE_Marshal(
    TPMI_ALG_CIPHER_MODE* source, BYTE** buffer, INT32* size)
{
    return TPM_ALG_ID_Marshal((TPM_ALG_ID*)(source), (buffer), (size));
}

// Table "Definition of TPMS_EMPTY Structure" (Part 2: Structures)
TPM_RC
TPMS_EMPTY_Unmarshal(TPMS_EMPTY* target, BYTE** buffer, INT32* size);
TPM_RC TPMS_EMPTY_Marshal(TPMS_EMPTY* source, BYTE** buffer, INT32* size);

// Table "Definition of TPMS_ALGORITHM_DESCRIPTION Structure" (Part 2: Structures)
TPM_RC TPMS_ALGORITHM_DESCRIPTION_Marshal(
    TPMS_ALGORITHM_DESCRIPTION* source, BYTE** buffer, INT32* size);

// Table "Definition of TPMU_HA Union" (Part 2: Structures)
TPM_RC
TPMU_HA_Unmarshal(TPMU_HA* target, BYTE** buffer, INT32* size, UINT32 selector);
TPM_RC TPMU_HA_Marshal(TPMU_HA* source, BYTE** buffer, INT32* size, UINT32 selector);

// Table "Definition of TPMT_HA Structure" (Part 2: Structures)
TPM_RC
TPMT_HA_Unmarshal(TPMT_HA* target, BYTE** buffer, INT32* size, BOOL flag);
TPM_RC TPMT_HA_Marshal(TPMT_HA* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_DIGEST Structure" (Part 2: Structures)
TPM_RC
TPM2B_DIGEST_Unmarshal(TPM2B_DIGEST* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_DIGEST_Marshal(TPM2B_DIGEST* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_DATA Structure" (Part 2: Structures)
TPM_RC
TPM2B_DATA_Unmarshal(TPM2B_DATA* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_DATA_Marshal(TPM2B_DATA* source, BYTE** buffer, INT32* size);

// Table "Definition of Types for TPM2B_NONCE" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_NONCE_Unmarshal(
    TPM2B_NONCE* target, BYTE** buffer, INT32* size)
{
    return TPM2B_DIGEST_Unmarshal((TPM2B_DIGEST*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM2B_NONCE_Marshal(TPM2B_NONCE* source, BYTE** buffer, INT32* size)
{
    return TPM2B_DIGEST_Marshal((TPM2B_DIGEST*)(source), (buffer), (size));
}

// Table "Definition of Types for TPM2B_AUTH" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_AUTH_Unmarshal(TPM2B_AUTH* target, BYTE** buffer, INT32* size)
{
    return TPM2B_DIGEST_Unmarshal((TPM2B_DIGEST*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM2B_AUTH_Marshal(TPM2B_AUTH* source, BYTE** buffer, INT32* size)
{
    return TPM2B_DIGEST_Marshal((TPM2B_DIGEST*)(source), (buffer), (size));
}

// Table "Definition of Types for TPM2B_OPERAND" (Part 2: Structures)
TPM_INLINE TPM_RC TPM2B_OPERAND_Unmarshal(
    TPM2B_OPERAND* target, BYTE** buffer, INT32* size)
{
    return TPM2B_DIGEST_Unmarshal((TPM2B_DIGEST*)(target), (buffer), (size));
}
TPM_INLINE TPM_RC TPM2B_OPERAND_Marshal(
    TPM2B_OPERAND* source, BYTE** buffer, INT32* size)
{
    return TPM2B_DIGEST_Marshal((TPM2B_DIGEST*)(source), (buffer), (size));
}

// Table "Definition of TPM2B_EVENT Structure" (Part 2: Structures)
TPM_RC
TPM2B_EVENT_Unmarshal(TPM2B_EVENT* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_EVENT_Marshal(TPM2B_EVENT* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_MAX_BUFFER Structure" (Part 2: Structures)
TPM_RC
TPM2B_MAX_BUFFER_Unmarshal(TPM2B_MAX_BUFFER* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_MAX_BUFFER_Marshal(TPM2B_MAX_BUFFER* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_MAX_NV_BUFFER Structure" (Part 2: Structures)
TPM_RC
TPM2B_MAX_NV_BUFFER_Unmarshal(
    TPM2B_MAX_NV_BUFFER* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_MAX_NV_BUFFER_Marshal(
    TPM2B_MAX_NV_BUFFER* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_TIMEOUT Structure" (Part 2: Structures)
TPM_RC
TPM2B_TIMEOUT_Unmarshal(TPM2B_TIMEOUT* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_TIMEOUT_Marshal(TPM2B_TIMEOUT* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_IV Structure" (Part 2: Structures)
TPM_RC
TPM2B_IV_Unmarshal(TPM2B_IV* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_IV_Marshal(TPM2B_IV* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_VENDOR_PROPERTY Structure" (Part 2: Structures)
TPM_RC
TPM2B_VENDOR_PROPERTY_Unmarshal(
    TPM2B_VENDOR_PROPERTY* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_VENDOR_PROPERTY_Marshal(
    TPM2B_VENDOR_PROPERTY* source, BYTE** buffer, INT32* size);

// Table "Definition of TPM2B_NAME Structure" (Part 2: Structures)
TPM_RC
TPM2B_NAME_Unmarshal(TPM2B_NAME* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_NAME_Marshal(TPM2B_NAME* source, BYTE** buffer, INT32* size);

TPM_RC TPMS_PCR_SELECTION_Marshal(TPMS_PCR_SELECTION *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_TK_CREATION_Marshal(TPMT_TK_CREATION *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_TK_VERIFIED_Marshal(TPMT_TK_VERIFIED *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_TK_AUTH_Marshal(TPMT_TK_AUTH *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_TK_HASHCHECK_Marshal(TPMT_TK_HASHCHECK *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ALG_PROPERTY_Marshal(TPMS_ALG_PROPERTY *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_TAGGED_PCR_SELECT_Marshal(TPMS_TAGGED_PCR_SELECT *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_TAGGED_POLICY_Marshal(TPMS_TAGGED_POLICY *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ACT_DATA_Marshal(TPMS_ACT_DATA *source, BYTE **buffer, INT32 *size);
#  if SEC_CHANNEL_SUPPORT
TPM_RC TPMS_SPDM_SESSION_INFO_Marshal(TPMS_SPDM_SESSION_INFO* source, BYTE** buffer, INT32* size);
#  endif  // SEC_CHANNEL_SUPPORT
TPM_RC TPMS_TAGGED_PROPERTY_Marshal(TPMS_TAGGED_PROPERTY *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_CC_Marshal(TPML_CC *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_CCA_Marshal(TPML_CCA *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_ALG_Marshal(TPML_ALG *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_DIGEST_Marshal(TPML_DIGEST *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_HANDLE_Marshal(TPML_HANDLE *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_DIGEST_VALUES_Marshal(TPML_DIGEST_VALUES *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_PCR_SELECTION_Marshal(TPML_PCR_SELECTION *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_ALG_PROPERTY_Marshal(TPML_ALG_PROPERTY *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_TAGGED_TPM_PROPERTY_Marshal(TPML_TAGGED_TPM_PROPERTY *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_TAGGED_PCR_PROPERTY_Marshal(TPML_TAGGED_PCR_PROPERTY *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_ECC_CURVE_Marshal(TPML_ECC_CURVE *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_TAGGED_POLICY_Marshal(TPML_TAGGED_POLICY *source, BYTE **buffer, INT32 *size);
TPM_RC TPML_ACT_DATA_Marshal(TPML_ACT_DATA *source, BYTE **buffer, INT32 *size);
#if SEC_CHANNEL_SUPPORT
TPM_RC TPML_PUB_KEY_Marshal(TPML_PUB_KEY* source, BYTE** buffer, INT32* size);
TPM_RC TPML_SPDM_SESSION_INFO_Marshal(TPML_SPDM_SESSION_INFO* source, BYTE** buffer, INT32* size);
#endif
TPM_RC TPMU_CAPABILITIES_Marshal(TPMU_CAPABILITIES *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMS_CAPABILITY_DATA_Marshal(TPMS_CAPABILITY_DATA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_CLOCK_INFO_Marshal(TPMS_CLOCK_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_TIME_INFO_Marshal(TPMS_TIME_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_TIME_ATTEST_INFO_Marshal(TPMS_TIME_ATTEST_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_CERTIFY_INFO_Marshal(TPMS_CERTIFY_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_QUOTE_INFO_Marshal(TPMS_QUOTE_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_COMMAND_AUDIT_INFO_Marshal(TPMS_COMMAND_AUDIT_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SESSION_AUDIT_INFO_Marshal(TPMS_SESSION_AUDIT_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_CREATION_INFO_Marshal(TPMS_CREATION_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_NV_CERTIFY_INFO_Marshal(TPMS_NV_CERTIFY_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_NV_DIGEST_CERTIFY_INFO_Marshal(TPMS_NV_DIGEST_CERTIFY_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPM_ST_ATTEST_NV_DIGEST_Marshal(TPMS_NV_DIGEST_CERTIFY_INFO *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_ST_ATTEST_Marshal(TPMI_ST_ATTEST *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_ATTEST_Marshal(TPMU_ATTEST  *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMS_ATTEST_Marshal(TPMS_ATTEST  *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_ATTEST_Marshal(TPM2B_ATTEST *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_AES_KEY_BITS_Marshal(TPMI_AES_KEY_BITS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_TDES_KEY_BITS_Marshal(TPMI_TDES_KEY_BITS *source, BYTE **buffer, INT32 *size); // libtpms added end
TPM_RC TPMI_CAMELLIA_KEY_BITS_Marshal(TPMI_CAMELLIA_KEY_BITS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_SYM_KEY_BITS_Marshal(TPMU_SYM_KEY_BITS *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMU_SYM_MODE_Marshal(TPMU_SYM_MODE *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMT_SYM_DEF_OBJECT_Marshal(TPMT_SYM_DEF_OBJECT *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_SYM_KEY_Marshal(TPM2B_SYM_KEY *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SYMCIPHER_PARMS_Marshal(TPMS_SYMCIPHER_PARMS *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_SENSITIVE_DATA_Marshal(TPM2B_SENSITIVE_DATA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SCHEME_HASH_Marshal(TPMS_SCHEME_HASH *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SCHEME_ECDAA_Marshal(TPMS_SCHEME_ECDAA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_ALG_KEYEDHASH_SCHEME_Marshal(TPMI_ALG_KEYEDHASH_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SCHEME_HMAC_Marshal(TPMS_SCHEME_HMAC *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SCHEME_XOR_Marshal(TPMS_SCHEME_XOR *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_KEYEDHASH_SCHEME_Marshal(TPMT_KEYEDHASH_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIG_SCHEME_RSASSA_Marshal(TPMS_SIG_SCHEME_RSASSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIG_SCHEME_RSAPSS_Marshal(TPMS_SIG_SCHEME_RSAPSS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIG_SCHEME_ECDSA_Marshal(TPMS_SIG_SCHEME_ECDSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIG_SCHEME_SM2_Marshal(TPMS_SIG_SCHEME_SM2 *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIG_SCHEME_ECSCHNORR_Marshal(TPMS_SIG_SCHEME_ECSCHNORR *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIG_SCHEME_ECDAA_Marshal(TPMS_SIG_SCHEME_ECDAA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ENC_SCHEME_OAEP_Marshal(TPMS_ENC_SCHEME_OAEP *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ENC_SCHEME_RSAES_Marshal(TPMS_ENC_SCHEME_RSAES *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_SCHEME_KEYEDHASH_Marshal(TPMU_SCHEME_KEYEDHASH *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMS_KEY_SCHEME_ECDH_Marshal(TPMS_KEY_SCHEME_ECDH *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_KEY_SCHEME_ECMQV_Marshal(TPMS_KEY_SCHEME_ECMQV*source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_KDF_SCHEME_MGF1_Marshal(TPMS_KDF_SCHEME_MGF1 *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_KDF_SCHEME_KDF1_SP800_56A_Marshal(TPMS_KDF_SCHEME_KDF1_SP800_56A *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_KDF_SCHEME_KDF2_Marshal(TPMS_KDF_SCHEME_KDF2 *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_KDF_SCHEME_KDF1_SP800_108_Marshal(TPMS_KDF_SCHEME_KDF1_SP800_108 *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_KDF_SCHEME_Marshal(TPMU_KDF_SCHEME *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMT_KDF_SCHEME_Marshal(TPMT_KDF_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_RSA_SCHEME_Marshal(TPMU_RSA_SCHEME *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMU_ECC_SCHEME_Marshal(TPMU_ECC_SCHEME *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMI_ALG_RSA_SCHEME_Marshal(TPMI_ALG_RSA_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_RSA_SCHEME_Marshal(TPMT_RSA_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_PUBLIC_KEY_RSA_Marshal(TPM2B_PUBLIC_KEY_RSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_RSA_KEY_BITS_Marshal(TPMI_RSA_KEY_BITS *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_PRIVATE_KEY_RSA_Marshal(TPM2B_PRIVATE_KEY_RSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_ECC_PARAMETER_Marshal(TPM2B_ECC_PARAMETER *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ECC_POINT_Marshal(TPMS_ECC_POINT *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_ECC_POINT_Marshal(TPM2B_ECC_POINT *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_ALG_ECC_SCHEME_Marshal(TPMI_ALG_ECC_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_ECC_CURVE_Marshal(TPMI_ECC_CURVE *source, BYTE **buffer, INT32 *size);
TPM_RC TPMT_ECC_SCHEME_Marshal(TPMT_ECC_SCHEME *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ALGORITHM_DETAIL_ECC_Marshal(TPMS_ALGORITHM_DETAIL_ECC *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_RSA_Marshal(TPMS_SIGNATURE_RSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_RSASSA_Marshal(TPMS_SIGNATURE_RSASSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_RSAPSS_Marshal(TPMS_SIGNATURE_RSAPSS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_ECC_Marshal(TPMS_SIGNATURE_ECC *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_ECDSA_Marshal(TPMS_SIGNATURE_ECDSA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_ECDAA_Marshal(TPMS_SIGNATURE_ECDAA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_SM2_Marshal(TPMS_SIGNATURE_SM2 *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_SIGNATURE_ECSCHNORR_Marshal(TPMS_SIGNATURE_ECSCHNORR *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_SIGNATURE_Marshal(TPMU_SIGNATURE *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMT_SIGNATURE_Marshal(TPMT_SIGNATURE *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_ENCRYPTED_SECRET_Marshal(TPM2B_ENCRYPTED_SECRET *source, BYTE **buffer, INT32 *size);
TPM_RC TPMI_ALG_PUBLIC_Marshal(TPMI_ALG_PUBLIC *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_PUBLIC_ID_Marshal(TPMU_PUBLIC_ID *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMS_KEYEDHASH_PARMS_Marshal(TPMS_KEYEDHASH_PARMS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_RSA_PARMS_Marshal(TPMS_RSA_PARMS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_ECC_PARMS_Marshal(TPMS_ECC_PARMS *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_PUBLIC_PARMS_Marshal(TPMU_PUBLIC_PARMS *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMT_PUBLIC_Marshal(TPMT_PUBLIC *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_PUBLIC_Marshal(TPM2B_PUBLIC *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_SENSITIVE_COMPOSITE_Marshal(TPMU_SENSITIVE_COMPOSITE *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMT_SENSITIVE_Marshal(TPMT_SENSITIVE *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_PRIVATE_Marshal(TPM2B_PRIVATE *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_ID_OBJECT_Marshal(TPM2B_ID_OBJECT *source, BYTE **buffer, INT32 *size);
TPM_RC TPMA_NV_Marshal(TPMA_NV *source, BYTE **buffer, INT32 *size);
TPM_RC TPMA_NV_EXP_Marshal(TPMA_NV_EXP *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_NV_PUBLIC_Marshal(TPMS_NV_PUBLIC *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_NV_PUBLIC_Marshal(TPM2B_NV_PUBLIC *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_NV_PUBLIC_EXP_ATTR_Marshal(TPMS_NV_PUBLIC_EXP_ATTR *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_NV_PUBLIC_2_Marshal(TPMU_NV_PUBLIC_2 *source, BYTE **buffer, INT32 *size, UINT8 selector);
TPM_RC TPMT_NV_PUBLIC_2_Marshal(TPMT_NV_PUBLIC_2 *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_NV_PUBLIC_2_Marshal(TPM2B_NV_PUBLIC_2 *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_CONTEXT_DATA_Marshal(TPM2B_CONTEXT_DATA  *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_CONTEXT_Marshal(TPMS_CONTEXT *source, BYTE **buffer, INT32 *size);
TPM_RC TPMS_CREATION_DATA_Marshal(TPMS_CREATION_DATA *source, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_CREATION_DATA_Marshal(TPM2B_CREATION_DATA *source, BYTE **buffer, INT32 *size);
TPM_RC TPMU_CAPABILITIES_Marshal(TPMU_CAPABILITIES* source, BYTE** buffer, INT32* size, UINT32 selector);
TPM_RC TPMS_CAPABILITY_DATA_Marshal(TPMS_CAPABILITY_DATA* source, BYTE** buffer, INT32* size);
TPM_RC TPMU_SET_CAPABILITIES_Unmarshal(TPMU_SET_CAPABILITIES* target, BYTE** buffer, INT32* size, UINT32 selector);
TPM_RC TPMS_SET_CAPABILITY_DATA_Unmarshal(TPMS_SET_CAPABILITY_DATA* target, BYTE** buffer, INT32* size);
TPM_RC TPM2B_SET_CAPABILITY_DATA_Unmarshal(TPM2B_SET_CAPABILITY_DATA* target, BYTE** buffer, INT32* size);

TPM_RC TPMU_SYM_KEY_BITS_Marshal(TPMU_SYM_KEY_BITS *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMU_HA_Marshal(TPMU_HA *source, BYTE **buffer, INT32 *size, UINT32 selector);
TPM_RC TPMT_HA_Marshal(TPMT_HA *source, BYTE **buffer, INT32 *size);
TPM_RC Array_Marshal(BYTE *sourceBuffer, UINT16 sourceSize, BYTE **buffer, INT32 *size);
TPM_RC TPM2B_Marshal(TPM2B *source, UINT32 maxSize, BYTE **buffer, INT32 *size); // libtpms changed

#  if SEC_CHANNEL_SUPPORT
TPM_RC TPM2B_PUBLIC_Array_Marshal(TPM2B_PUBLIC* source, BYTE** buffer, INT32* size, INT32 count);
TPM_RC TPMS_SPDM_SESSION_INFO_Array_Marshal(TPMS_SPDM_SESSION_INFO* source, BYTE** buffer, INT32* size, INT32 count);
#  endif  // SEC_CHANNEL_SUPPORT

#endif
