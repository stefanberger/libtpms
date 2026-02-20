// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "Marshal_fp.h"
#include <tpm_public/GpMacros.h>

#include "CryptEccMain_fp.h"        				// libtpms added begin
#include "RuntimeAlgorithm_fp.h"

#include <assert.h>

#define STORE_TARGET(TARGET) typeof(*TARGET) orig_target = *TARGET;
#define RESTORE_TARGET(RESULT, TARGET) \
    do {\
        if (RESULT != TPM_RC_SUCCESS) {\
            *TARGET = orig_target; \
        }\
    } while (0);

#define MARSHAL(STRUCT) \
TPM_RC STRUCT##_Marshal(STRUCT *source, BYTE** buffer, INT32* size) \
{\
    INT32 osize = *size;\
    STRUCT##_MarshalUnmarshal(source, buffer, size, TRUE);\
    return osize - *size;\
}

#define UNION_MARSHAL(STRUCT) \
TPM_RC STRUCT##_Marshal(STRUCT *source, BYTE** buffer, INT32* size, UINT32 selector) \
{\
    INT32 osize = *size;\
    STRUCT##_MarshalUnmarshal(source, buffer, size, TRUE, selector);\
    return osize - *size;\
}

#define MARSHAL_FLAGGED(STRUCT, FLAG) \
TPM_RC STRUCT##_Marshal(STRUCT *source, BYTE** buffer, INT32* size) \
{\
    INT32 osize = *size;\
    STRUCT##_FlaggedMarshalUnmarshal(source, buffer, size, TRUE, FLAG);\
    return osize - *size;\
}

#define UNMARSHAL(STRUCT) \
TPM_RC STRUCT##_Unmarshal(STRUCT *target, BYTE** buffer, INT32* size) \
{\
    STORE_TARGET(target);\
    TPM_RC result = STRUCT##_MarshalUnmarshal(target, buffer, size, FALSE);\
    RESTORE_TARGET(result, target);\
    return result;\
}

#define UNION_UNMARSHAL(STRUCT) \
TPM_RC STRUCT##_Unmarshal(STRUCT *target, BYTE** buffer, INT32* size, UINT32 selector) \
{\
    STORE_TARGET(target);\
    TPM_RC result = STRUCT##_MarshalUnmarshal(target, buffer, size, FALSE, selector);\
    RESTORE_TARGET(result, target);\
    return result;\
}

#define UNMARSHAL_CLEAR(STRUCT, CLEAR_FIELD) \
TPM_RC STRUCT##_Unmarshal(STRUCT *target, BYTE** buffer, INT32* size) \
{\
    STORE_TARGET(target);\
    TPM_RC result = STRUCT##_MarshalUnmarshal(target, buffer, size, FALSE);\
    RESTORE_TARGET(result, target);\
    if (result) {\
        CLEAR_FIELD = 0;\
    }\
    return result;\
}

#define FLAGGED_UNMARSHAL(STRUCT, PREFIX) \
TPM_RC STRUCT##_Unmarshal(STRUCT *target, BYTE** buffer, INT32* size, int flag) \
{\
    STORE_TARGET(target);\
    TPM_RC result = PREFIX##STRUCT##_FlaggedMarshalUnmarshal(target, buffer, size, FALSE, flag);\
    RESTORE_TARGET(result, target);\
    return result;\
}

#define FLAGGED_UNMARSHAL_CLEAR(STRUCT, CLEAR_FIELD) \
TPM_RC STRUCT##_Unmarshal(STRUCT *target, BYTE** buffer, INT32* size, int flag) \
{\
    STORE_TARGET(target);\
    TPM_RC result = STRUCT##_FlaggedMarshalUnmarshal(target, buffer, size, FALSE, flag);\
    if (result) {\
        CLEAR_FIELD = 0;\
    }\
    RESTORE_TARGET(result, target);\
    return result;\
}
								// libtpms added end

// Table "Definition of Base Types" (Part 2: Structures)
//   UINT8 definition
TPM_RC
UINT8_MarshalUnmarshal(UINT8* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    if(*size < 1)
    {
        return TPM_RC_INSUFFICIENT;
    }

    if(marshal)
    {
        UINT8_TO_BYTE_ARRAY(*target, *buffer);
    }
    else
    {
        *target = BYTE_ARRAY_TO_UINT8(*buffer);
    }

    *buffer += 1;
    *size -= 1;
    return TPM_RC_SUCCESS;
}
TPM_RC UINT8_Unmarshal(UINT8* target, BYTE** buffer, INT32* size)
{
    return UINT8_MarshalUnmarshal(target, buffer, size, FALSE);
}

//   UINT16 definition
TPM_RC
UINT16_MarshalUnmarshal(UINT16* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    if(*size < 2)
    {
        return TPM_RC_INSUFFICIENT;
    }

    if(marshal)
    {
        UINT16_TO_BYTE_ARRAY(*target, *buffer);
    }
    else
    {
        *target = BYTE_ARRAY_TO_UINT16(*buffer);
    }

    *buffer += 2;
    *size -= 2;
    return TPM_RC_SUCCESS;
}
TPM_RC UINT16_Unmarshal(UINT16* target, BYTE** buffer, INT32* size)
{
    return UINT16_MarshalUnmarshal(target, buffer, size, FALSE);
}

//   UINT32 definition
TPM_RC
UINT32_MarshalUnmarshal(UINT32* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    if(*size < 4)
    {
        return TPM_RC_INSUFFICIENT;
    }

    if(marshal)
    {
        UINT32_TO_BYTE_ARRAY(*target, *buffer);
    }
    else
    {
        *target = BYTE_ARRAY_TO_UINT32(*buffer);
    }

    *buffer += 4;
    *size -= 4;
    return TPM_RC_SUCCESS;
}
TPM_RC UINT32_Unmarshal(UINT32* target, BYTE** buffer, INT32* size)
{
    return UINT32_MarshalUnmarshal(target, buffer, size, FALSE);
}

//   UINT64 definition
TPM_RC
UINT64_MarshalUnmarshal(UINT64* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if(*size < 8)
    {
        return TPM_RC_INSUFFICIENT;
    }

    if(marshal)
    {
        UINT64_TO_BYTE_ARRAY(*target, *buffer);
    }
    else
    {
        *target = BYTE_ARRAY_TO_UINT64(*buffer);
    }

    *buffer += 8;
    *size -= 8;
    return TPM_RC_SUCCESS;
}
TPM_RC UINT64_Unmarshal(UINT64* target, BYTE** buffer, INT32* size)
{
    return UINT64_MarshalUnmarshal(target, buffer, size, FALSE);
}

// Table "Definition of TPM_CC Constants" (Part 2: Structures)
TPM_RC
TPM_CC_MarshalUnmarshal(TPM_CC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    // We don't have to validate the command code here because it is validated
    // by the caller (i.e., command dispatching).

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM_ECC_CURVE Constants" (Part 2: Structures)
TPM_RC
TPM_ECC_CURVE_MarshalUnmarshal(
    TPM_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPMI_ECC_CURVE_FlaggedMarshalUnmarshal(
        target, buffer, size, marshal, FALSE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (*target != TPM_ECC_NONE &&
            !CryptEccIsCurveRuntimeUsable(*target)) {
            result = TPM_RC_CURVE;
        }
        if (result == TPM_RC_SUCCESS && *target != TPM_ECC_NONE &&
            !RuntimeAlgorithmEccKeySizeCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                                    TPM_ALG_ECC,
                                                    CryptoEcc_GetKeySizeForCurve(*target),
                                                    *target,
                                                    g_RuntimeProfile.stateFormatLevel)) {
            result = TPM_RC_CURVE;
        }
        RESTORE_TARGET(result, target);
    }

    return result;				// libtpms added end
}
UNMARSHAL(TPM_ECC_CURVE)

// Table "Definition of TPM_CLOCK_ADJUST Constants" (Part 2: Structures)
TPM_RC
TPM_CLOCK_ADJUST_MarshalUnmarshal(
    TPM_CLOCK_ADJUST* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT8_MarshalUnmarshal((UINT8*)target, buffer, size, marshal));
    switch(*target)
    {
        case TPM_CLOCK_COARSE_SLOWER:
        case TPM_CLOCK_MEDIUM_SLOWER:
        case TPM_CLOCK_FINE_SLOWER:
        case TPM_CLOCK_NO_CHANGE:
        case TPM_CLOCK_FINE_FASTER:
        case TPM_CLOCK_MEDIUM_FASTER:
        case TPM_CLOCK_COARSE_FASTER:
            break;
        default:
            return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM_EO Constants" (Part 2: Structures)
TPM_RC
TPM_EO_MarshalUnmarshal(TPM_EO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
        case TPM_EO_EQ:
        case TPM_EO_NEQ:
        case TPM_EO_SIGNED_GT:
        case TPM_EO_UNSIGNED_GT:
        case TPM_EO_SIGNED_LT:
        case TPM_EO_UNSIGNED_LT:
        case TPM_EO_SIGNED_GE:
        case TPM_EO_UNSIGNED_GE:
        case TPM_EO_SIGNED_LE:
        case TPM_EO_UNSIGNED_LE:
        case TPM_EO_BITSET:
        case TPM_EO_BITCLEAR:
            break;
        default:
            return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM_SU Constants" (Part 2: Structures)
TPM_RC
TPM_SU_MarshalUnmarshal(TPM_SU* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
        case TPM_SU_CLEAR:
        case TPM_SU_STATE:
            break;
        default:
            return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM_SE Constants" (Part 2: Structures)
TPM_RC
TPM_SE_MarshalUnmarshal(TPM_SE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT8_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
        case TPM_SE_HMAC:
        case TPM_SE_POLICY:
        case TPM_SE_TRIAL:
            break;
        default:
            return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM_CAP Constants" (Part 2: Structures)
TPM_RC
TPM_CAP_MarshalUnmarshal(TPM_CAP* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
        case TPM_CAP_ALGS:
        case TPM_CAP_HANDLES:
        case TPM_CAP_COMMANDS:
        case TPM_CAP_PP_COMMANDS:
        case TPM_CAP_AUDIT_COMMANDS:
        case TPM_CAP_PCRS:
        case TPM_CAP_TPM_PROPERTIES:
        case TPM_CAP_PCR_PROPERTIES:
#if ALG_ECC
        case TPM_CAP_ECC_CURVES:
#endif  // ALG_ECC
        case TPM_CAP_AUTH_POLICIES:
        case TPM_CAP_ACT:
#if SEC_CHANNEL_SUPPORT
        case TPM_CAP_PUB_KEYS:
        case TPM_CAP_SPDM_SESSION_INFO:
#endif  // SEC_CHANNEL_SUPPORT
        case TPM_CAP_VENDOR_PROPERTY:
            break;
        default:
            return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_ALGORITHM Bits" (Part 2: Structures)
TPM_RC
TPMA_ALGORITHM_MarshalUnmarshal(
    TPMA_ALGORITHM* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*target & TPMA_ALGORITHM_RESERVED_BITS)
    {
        return TPM_RC_RESERVED_BITS;
    }

    return TPM_RC_SUCCESS;
}
// Table "Definition of TPMA_OBJECT Bits" (Part 2: Structures)
TPM_RC
TPMA_OBJECT_MarshalUnmarshal(
    TPMA_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*target & TPMA_OBJECT_RESERVED_BITS)
    {
        return TPM_RC_RESERVED_BITS;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_SESSION Bits" (Part 2: Structures)
TPM_RC
TPMA_SESSION_MarshalUnmarshal(
    TPMA_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT8_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*target & TPMA_SESSION_RESERVED_BITS)
    {
        return TPM_RC_RESERVED_BITS;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_LOCALITY Bits" (Part 2: Structures)
TPM_RC
TPMA_LOCALITY_MarshalUnmarshal(
    TPMA_LOCALITY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT8_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*target & TPMA_LOCALITY_RESERVED_BITS)
    {
        return TPM_RC_RESERVED_BITS;
    }
    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_CC Bits" (Part 2: Structures)
TPM_RC
TPMA_CC_MarshalUnmarshal(TPMA_CC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*target & TPMA_CC_RESERVED_BITS)
    {
        return TPM_RC_RESERVED_BITS;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_ACT Bits" (Part 2: Structures)
TPM_RC
TPMA_ACT_MarshalUnmarshal(TPMA_ACT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*target & TPMA_ACT_RESERVED_BITS)
    {
        return TPM_RC_RESERVED_BITS;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMI_YES_NO Type" (Part 2: Structures)
TPM_RC
TPMI_YES_NO_MarshalUnmarshal(
    TPMI_YES_NO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT8_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
        case NO:
        case YES:
            break;
        default:
            return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}

// Internal helper for unmarshaling and checking a TPM_HANDLE against a list of
// valid ranges.
TPM_RC TPM_HANDLE_MarshalUnmarshal(TPM_HANDLE*             target,
                                   BYTE**                  buffer,
                                   INT32*                  size,
                                   BOOL                    marshal,
                                   const TPM_HANDLE_RANGE* ranges,
                                   INT32                   rangeCount)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));

    BOOL validated = FALSE;
    for(INT32 i = 0; i < rangeCount; i++)
    {
        const TPM_HANDLE_RANGE* range = &ranges[i];
        if(*target >= range->min && *target <= range->max)
        {
            validated = TRUE;
            break;
        }
    }
    if(validated)
    {
        return TPM_RC_SUCCESS;
    }
    else
    {
        return TPM_RC_VALUE;
    }
}

const TPM_HANDLE_RANGE TPMI_DH_OBJECT_RANGES[] = {
    {TRANSIENT_FIRST, TRANSIENT_LAST},
    {PERSISTENT_FIRST, PERSISTENT_LAST},
    // By convention, TPM_RH_NULL is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RH_NULL, TPM_RH_NULL},
};

// Table "Definition of TPMI_DH_OBJECT Type" (Part 2: Structures)
TPM_RC TPMI_DH_OBJECT_Plus_MarshalUnmarshal(
    TPMI_DH_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_OBJECT_RANGES,
                                       ARRAYSIZE(TPMI_DH_OBJECT_RANGES));
}
TPM_RC TPMI_DH_OBJECT_MarshalUnmarshal(
    TPMI_DH_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_OBJECT_RANGES,
                                       ARRAYSIZE(TPMI_DH_OBJECT_RANGES) - 1);
}

const TPM_HANDLE_RANGE TPMI_DH_PARENT_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_FW_OWNER, TPM_RH_FW_OWNER},
    {TPM_RH_FW_ENDORSEMENT, TPM_RH_FW_ENDORSEMENT},
    {TPM_RH_FW_PLATFORM, TPM_RH_FW_PLATFORM},
    {TPM_RH_NULL, TPM_RH_NULL},
    {TPM_RH_FW_NULL, TPM_RH_FW_NULL},
    {SVN_NULL_FIRST, SVN_NULL_LAST},
    {SVN_OWNER_FIRST, SVN_OWNER_LAST},
    {SVN_ENDORSEMENT_FIRST, SVN_ENDORSEMENT_LAST},
    {SVN_PLATFORM_FIRST, SVN_PLATFORM_LAST},
    {TRANSIENT_FIRST, TRANSIENT_LAST},
    {PERSISTENT_FIRST, PERSISTENT_LAST},
};

// Table "Definition of TPMI_DH_PARENT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_PARENT_Plus_MarshalUnmarshal(
    TPMI_DH_PARENT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_PARENT_RANGES,
                                       ARRAYSIZE(TPMI_DH_PARENT_RANGES));
}

const TPM_HANDLE_RANGE TPMI_DH_PERSISTENT_RANGES[] = {
    {PERSISTENT_FIRST, PERSISTENT_LAST},
};

// Table "Definition of TPMI_DH_PERSISTENT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_PERSISTENT_MarshalUnmarshal(
    TPMI_DH_PERSISTENT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_PERSISTENT_RANGES,
                                       ARRAYSIZE(TPMI_DH_PERSISTENT_RANGES));
}

const TPM_HANDLE_RANGE TPMI_DH_ENTITY_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_LOCKOUT, TPM_RH_LOCKOUT},
    {TRANSIENT_FIRST, TRANSIENT_LAST},
    {PERSISTENT_FIRST, PERSISTENT_LAST},
    {NV_INDEX_FIRST, NV_INDEX_LAST},
    {PCR_FIRST, PCR_LAST},
    {TPM_RH_AUTH_00, TPM_RH_AUTH_FF},
    // By convention, TPM_RH_NULL is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RH_NULL, TPM_RH_NULL},
};

// Table "Definition of TPMI_DH_ENTITY Type" (Part 2: Structures)
TPM_RC
TPMI_DH_ENTITY_Plus_MarshalUnmarshal(
    TPMI_DH_ENTITY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_ENTITY_RANGES,
                                       ARRAYSIZE(TPMI_DH_ENTITY_RANGES));
}
TPM_RC
TPMI_DH_ENTITY_MarshalUnmarshal(
    TPMI_DH_ENTITY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_ENTITY_RANGES,
                                       ARRAYSIZE(TPMI_DH_ENTITY_RANGES) - 1);
}
const TPM_HANDLE_RANGE TPMI_DH_PCR_RANGES[] = {
    {PCR_FIRST, PCR_LAST},
    // By convention, TPM_RH_NULL is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RH_NULL, TPM_RH_NULL},
};

// Table "Definition of TPMI_DH_PCR Type" (Part 2: Structures)
TPM_RC
TPMI_DH_PCR_Plus_MarshalUnmarshal(
    TPMI_DH_PCR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_PCR_RANGES,
                                       ARRAYSIZE(TPMI_DH_PCR_RANGES));
}
TPM_RC
TPMI_DH_PCR_MarshalUnmarshal(
    TPMI_DH_PCR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_PCR_RANGES,
                                       ARRAYSIZE(TPMI_DH_PCR_RANGES) - 1);
}

const TPM_HANDLE_RANGE TPMI_SH_AUTH_SESSION_RANGES[] = {
    {HMAC_SESSION_FIRST, HMAC_SESSION_LAST},
    {POLICY_SESSION_FIRST, POLICY_SESSION_LAST},
    // By convention, TPM_RS_PW is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RS_PW, TPM_RS_PW},
};

// Table "Definition of TPMI_SH_AUTH_SESSION Type" (Part 2: Structures)
TPM_RC
TPMI_SH_AUTH_SESSION_Plus_MarshalUnmarshal(
    TPMI_SH_AUTH_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_SH_AUTH_SESSION_RANGES,
                                       ARRAYSIZE(TPMI_SH_AUTH_SESSION_RANGES));
}
TPM_RC
TPMI_SH_AUTH_SESSION_MarshalUnmarshal(
    TPMI_SH_AUTH_SESSION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_SH_AUTH_SESSION_RANGES,
                                       ARRAYSIZE(TPMI_SH_AUTH_SESSION_RANGES) - 1);
}

const TPM_HANDLE_RANGE TPMI_SH_HMAC_RANGES[] = {
    {HMAC_SESSION_FIRST, HMAC_SESSION_LAST},
};

// Table "Definition of TPMI_SH_HMAC Type" (Part 2: Structures)
TPM_RC
TPMI_SH_HMAC_MarshalUnmarshal(
    TPMI_SH_HMAC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_SH_HMAC_RANGES,
                                       ARRAYSIZE(TPMI_SH_HMAC_RANGES));
}

const TPM_HANDLE_RANGE TPMI_SH_POLICY_RANGES[] = {
    {POLICY_SESSION_FIRST, POLICY_SESSION_LAST},
};

// Table "Definition of TPMI_SH_POLICY Type" (Part 2: Structures)
TPM_RC
TPMI_SH_POLICY_MarshalUnmarshal(
    TPMI_SH_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_SH_POLICY_RANGES,
                                       ARRAYSIZE(TPMI_SH_POLICY_RANGES));
}

const TPM_HANDLE_RANGE TPMI_DH_CONTEXT_RANGES[] = {
    {HMAC_SESSION_FIRST, HMAC_SESSION_LAST},
    {POLICY_SESSION_FIRST, POLICY_SESSION_LAST},
    {TRANSIENT_FIRST, TRANSIENT_LAST},
};

// Table "Definition of TPMI_DH_CONTEXT Type" (Part 2: Structures)
TPM_RC
TPMI_DH_CONTEXT_MarshalUnmarshal(
    TPMI_DH_CONTEXT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_CONTEXT_RANGES,
                                       ARRAYSIZE(TPMI_DH_CONTEXT_RANGES));
}

const TPM_HANDLE_RANGE TPMI_DH_SAVED_RANGES[] = {
    {HMAC_SESSION_FIRST, HMAC_SESSION_LAST},
    {POLICY_SESSION_FIRST, POLICY_SESSION_LAST},
    {0x80000000, 0x80000002},
};

// Table "Definition of TPMI_DH_SAVED Type" (Part 2: Structures)
TPM_RC
TPMI_DH_SAVED_MarshalUnmarshal(
    TPMI_DH_SAVED* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_DH_SAVED_RANGES,
                                       ARRAYSIZE(TPMI_DH_SAVED_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_HIERARCHY_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_FW_OWNER, TPM_RH_FW_OWNER},
    {TPM_RH_FW_ENDORSEMENT, TPM_RH_FW_ENDORSEMENT},
    {TPM_RH_FW_PLATFORM, TPM_RH_FW_PLATFORM},
    {TPM_RH_NULL, TPM_RH_NULL},
    {TPM_RH_FW_NULL, TPM_RH_FW_NULL},
    {SVN_NULL_FIRST, SVN_NULL_LAST},
    {SVN_OWNER_FIRST, SVN_OWNER_LAST},
    {SVN_ENDORSEMENT_FIRST, SVN_ENDORSEMENT_LAST},
    {SVN_PLATFORM_FIRST, SVN_PLATFORM_LAST},
};

// Table "Definition of TPMI_RH_HIERARCHY Type" (Part 2: Structures)
TPM_RC
TPMI_RH_HIERARCHY_MarshalUnmarshal(
    TPMI_RH_HIERARCHY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_HIERARCHY_RANGES,
                                       ARRAYSIZE(TPMI_RH_HIERARCHY_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_ENABLES_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_PLATFORM_NV, TPM_RH_PLATFORM_NV},
    // By convention, TPM_RH_NULL is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RH_NULL, TPM_RH_NULL},
};

// Table "Definition of TPMI_RH_ENABLES Type" (Part 2: Structures)
TPM_RC
TPMI_RH_ENABLES_Plus_MarshalUnmarshal(
    TPMI_RH_ENABLES* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_ENABLES_RANGES,
                                       ARRAYSIZE(TPMI_RH_ENABLES_RANGES));
}
TPM_RC
TPMI_RH_ENABLES_MarshalUnmarshal(
    TPMI_RH_ENABLES* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_ENABLES_RANGES,
                                       ARRAYSIZE(TPMI_RH_ENABLES_RANGES) - 1);
}

const TPM_HANDLE_RANGE TPMI_RH_HIERARCHY_AUTH_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_LOCKOUT, TPM_RH_LOCKOUT},
};

// Table "Definition of TPMI_RH_HIERARCHY_AUTH Type" (Part 2: Structures)
TPM_RC
TPMI_RH_HIERARCHY_AUTH_MarshalUnmarshal(
    TPMI_RH_HIERARCHY_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_HIERARCHY_AUTH_RANGES,
                                       ARRAYSIZE(TPMI_RH_HIERARCHY_AUTH_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_HIERARCHY_POLICY_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_LOCKOUT, TPM_RH_LOCKOUT},
    {TPM_RH_ACT_0, TPM_RH_ACT_F},
};

// Table "Definition of TPMI_RH_HIERARCHY_POLICY Type" (Part 2: Structures)
TPM_RC
TPMI_RH_HIERARCHY_POLICY_MarshalUnmarshal(
    TPMI_RH_HIERARCHY_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_HIERARCHY_POLICY_RANGES,
                                       ARRAYSIZE(TPMI_RH_HIERARCHY_POLICY_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_BASE_HIERARCHY_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
};

// Table "Definition of TPMI_RH_BASE_HIERARCHY Type" (Part 2: Structures)
TPM_RC
TPMI_RH_BASE_HIERARCHY_MarshalUnmarshal(
    TPMI_RH_BASE_HIERARCHY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_BASE_HIERARCHY_RANGES,
                                       ARRAYSIZE(TPMI_RH_BASE_HIERARCHY_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_PLATFORM_RANGES[] = {
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
};

// Table "Definition of TPMI_RH_PLATFORM Type" (Part 2: Structures)
TPM_RC
TPMI_RH_PLATFORM_MarshalUnmarshal(
    TPMI_RH_PLATFORM* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_PLATFORM_RANGES,
                                       ARRAYSIZE(TPMI_RH_PLATFORM_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_OWNER_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    // By convention, TPM_RH_NULL is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RH_NULL, TPM_RH_NULL},
};

// Table "Definition of TPMI_RH_OWNER Type" (Part 2: Structures)
TPM_RC
TPMI_RH_OWNER_Plus_MarshalUnmarshal(
    TPMI_RH_OWNER* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_OWNER_RANGES,
                                       ARRAYSIZE(TPMI_RH_OWNER_RANGES));
}
TPM_RC
TPMI_RH_OWNER_MarshalUnmarshal(
    TPMI_RH_OWNER* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_OWNER_RANGES,
                                       ARRAYSIZE(TPMI_RH_OWNER_RANGES) - 1);
}

const TPM_HANDLE_RANGE TPMI_RH_ENDORSEMENT_RANGES[] = {
    {TPM_RH_ENDORSEMENT, TPM_RH_ENDORSEMENT},
    // By convention, TPM_RH_NULL is the last one, so we can just decrement the
    // size of the range list when flag is FALSE.
    {TPM_RH_NULL, TPM_RH_NULL},
};

// Table "Definition of TPMI_RH_ENDORSEMENT Type" (Part 2: Structures)
TPM_RC
TPMI_RH_ENDORSEMENT_Plus_MarshalUnmarshal(
    TPMI_RH_ENDORSEMENT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_ENDORSEMENT_RANGES,
                                       ARRAYSIZE(TPMI_RH_ENDORSEMENT_RANGES));
}
TPM_RC
TPMI_RH_ENDORSEMENT_MarshalUnmarshal(
    TPMI_RH_ENDORSEMENT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_ENDORSEMENT_RANGES,
                                       ARRAYSIZE(TPMI_RH_ENDORSEMENT_RANGES) - 1);
}

const TPM_HANDLE_RANGE TPMI_RH_PROVISION_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
};

// Table "Definition of TPMI_RH_PROVISION Type" (Part 2: Structures)
TPM_RC
TPMI_RH_PROVISION_MarshalUnmarshal(
    TPMI_RH_PROVISION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_PROVISION_RANGES,
                                       ARRAYSIZE(TPMI_RH_PROVISION_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_CLEAR_RANGES[] = {
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {TPM_RH_LOCKOUT, TPM_RH_LOCKOUT},
};

// Table "Definition of TPMI_RH_CLEAR Type" (Part 2: Structures)
TPM_RC
TPMI_RH_CLEAR_MarshalUnmarshal(
    TPMI_RH_CLEAR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_CLEAR_RANGES,
                                       ARRAYSIZE(TPMI_RH_CLEAR_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_NV_AUTH_RANGES[] = {
    {TPM_RH_OWNER, TPM_RH_OWNER},
    {TPM_RH_PLATFORM, TPM_RH_PLATFORM},
    {NV_INDEX_FIRST, NV_INDEX_LAST},
};

// Table "Definition of TPMI_RH_NV_AUTH Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_AUTH_MarshalUnmarshal(
    TPMI_RH_NV_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_NV_AUTH_RANGES,
                                       ARRAYSIZE(TPMI_RH_NV_AUTH_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_LOCKOUT_RANGES[] = {
    {TPM_RH_LOCKOUT, TPM_RH_LOCKOUT},
};

// Table "Definition of TPMI_RH_LOCKOUT Type" (Part 2: Structures)
TPM_RC
TPMI_RH_LOCKOUT_MarshalUnmarshal(
    TPMI_RH_LOCKOUT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_LOCKOUT_RANGES,
                                       ARRAYSIZE(TPMI_RH_LOCKOUT_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_NV_INDEX_RANGES[] = {
    {NV_INDEX_FIRST, NV_INDEX_LAST},
    {EXTERNAL_NV_FIRST, EXTERNAL_NV_LAST},
    {PERMANENT_NV_FIRST, PERMANENT_NV_LAST},
};

// Table "Definition of TPMI_RH_NV_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_NV_INDEX_RANGES,
                                       ARRAYSIZE(TPMI_RH_NV_INDEX_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_NV_DEFINED_INDEX_RANGES[] = {
    {NV_INDEX_FIRST, NV_INDEX_LAST},
    {EXTERNAL_NV_FIRST, EXTERNAL_NV_LAST},
};

// Table "Definition of TPMI_RH_NV_DEFINED_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_DEFINED_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_DEFINED_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_NV_DEFINED_INDEX_RANGES,
                                       ARRAYSIZE(TPMI_RH_NV_DEFINED_INDEX_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_NV_LEGACY_INDEX_RANGES[] = {
    {NV_INDEX_FIRST, NV_INDEX_LAST},
};

// Table "Definition of TPMI_RH_NV_LEGACY_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_LEGACY_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_LEGACY_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_NV_LEGACY_INDEX_RANGES,
                                       ARRAYSIZE(TPMI_RH_NV_LEGACY_INDEX_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_NV_EXP_INDEX_RANGES[] = {
    {NV_INDEX_FIRST, NV_INDEX_LAST},
};

// Table "Definition of TPMI_RH_NV_EXP_INDEX Type" (Part 2: Structures)
TPM_RC
TPMI_RH_NV_EXP_INDEX_MarshalUnmarshal(
    TPMI_RH_NV_EXP_INDEX* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_NV_EXP_INDEX_RANGES,
                                       ARRAYSIZE(TPMI_RH_NV_EXP_INDEX_RANGES));
}

const TPM_HANDLE_RANGE TPMI_RH_NV_ACT_INDEX_RANGES[] = {
    {TPM_RH_ACT_0, TPM_RH_ACT_F},
};

// Table "Definition of TPMI_RH_ACT Type" (Part 2: Structures)
TPM_RC
TPMI_RH_ACT_MarshalUnmarshal(
    TPMI_RH_ACT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_HANDLE_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_RH_NV_ACT_INDEX_RANGES,
                                       ARRAYSIZE(TPMI_RH_NV_ACT_INDEX_RANGES));
}

// Internal helper for unmarshaling and checking a TPM_ALG_ID against a list of
// valid values. Returns `error` if the value wasn't one of the expected values.
TPM_RC TPM_ALG_ID_MarshalUnmarshal(TPM_ALG_ID*       target,
                                   BYTE**            buffer,
                                   INT32*            size,
                                   BOOL              marshal,
                                   const TPM_ALG_ID* values,
                                   INT32             valuesCount,
                                   TPM_RC            error)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));

    BOOL validated = FALSE;
    for(INT32 i = 0; i < valuesCount; i++)
    {
        if(*target == values[i])
        {
            validated = TRUE;
            break;
        }
    }
    if(validated)
    {
        return TPM_RC_SUCCESS;
    }
    else
    {
        return error;
    }
}

const TPM_ALG_ID TPMI_ALG_HASH_VALUES[] = {
#if ALG_SHA1
    TPM_ALG_SHA1,
#endif  // ALG_SHA1
#if ALG_SHA256
    TPM_ALG_SHA256,
#endif  // ALG_SHA256
#if ALG_SHA384
    TPM_ALG_SHA384,
#endif  // ALG_SHA384
#if ALG_SHA512
    TPM_ALG_SHA512,
#endif  // ALG_SHA512
#if ALG_SHA256_192
    TPM_ALG_SHA256_192,
#endif  // ALG_SHA256_192
#if ALG_SM3_256
    TPM_ALG_SM3_256,
#endif  // ALG_SM3_256
#if ALG_SHA3_256
    TPM_ALG_SHA3_256,
#endif  // ALG_SHA3_256
#if ALG_SHA3_384
    TPM_ALG_SHA3_384,
#endif  // ALG_SHA3_384
#if ALG_SHA3_512
    TPM_ALG_SHA3_512,
#endif  // ALG_SHA3_512
#if ALG_SHAKE256_192
    TPM_ALG_SHAKE256_192,
#endif  // ALG_SHAKE256_192
#if ALG_SHAKE256_256
    TPM_ALG_SHAKE256_256,
#endif  // ALG_SHAKE256_256
#if ALG_SHAKE256_512
    TPM_ALG_SHAKE256_512,
#endif  // ALG_SHAKE256_512
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_HASH Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_HASH_Plus_MarshalUnmarshal(
    TPMI_ALG_HASH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_HASH_VALUES,
                                       ARRAYSIZE(TPMI_ALG_HASH_VALUES),
                                       TPM_RC_HASH);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_HASH;
        }
        RESTORE_TARGET(result, target);
    }
    return result;
}
TPM_RC
TPMI_ALG_HASH_MarshalUnmarshal(
    TPMI_ALG_HASH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_HASH_VALUES,
                                       ARRAYSIZE(TPMI_ALG_HASH_VALUES) - 1,
                                       TPM_RC_HASH);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_HASH;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_HASH,)

const TPM_ALG_ID TPMI_ALG_SYM_VALUES[] = {
#if ALG_AES
    TPM_ALG_AES,
#endif  // ALG_AES
#if ALG_XOR
    TPM_ALG_XOR,
#endif  // ALG_XOR
#if ALG_SM4
    TPM_ALG_SM4,
#endif  // ALG_SM4
#if ALG_CAMELLIA
    TPM_ALG_CAMELLIA,
#endif  // ALG_CAMELLIA
#if ALG_TDES // 	libtpms added begin
    TPM_ALG_TDES,
#endif // ALG_TDES	libtpms added end
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_SYM Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SYM_Plus_MarshalUnmarshal(
    TPMI_ALG_SYM* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SYM_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SYM_VALUES),
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_SYM_MarshalUnmarshal(
    TPMI_ALG_SYM* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SYM_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SYM_VALUES) - 1,
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_SYM,)

const TPM_ALG_ID TPMI_ALG_SYM_OBJECT_VALUES[] = {
#if ALG_AES
    TPM_ALG_AES,
#endif  // ALG_AES
#if ALG_SM4
    TPM_ALG_SM4,
#endif  // ALG_SM4
#if ALG_CAMELLIA
    TPM_ALG_CAMELLIA,
#endif  // ALG_CAMELLIA
#if ALG_TDES                // libtpms added begin
    TPM_ALG_TDES,
#endif                      // libtpms added end
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_SYM_OBJECT Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SYM_OBJECT_Plus_MarshalUnmarshal(
    TPMI_ALG_SYM_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SYM_OBJECT_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SYM_OBJECT_VALUES),
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_SYM_OBJECT_MarshalUnmarshal(
    TPMI_ALG_SYM_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SYM_OBJECT_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SYM_OBJECT_VALUES) - 1,
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_SYM_OBJECT,)

const TPM_ALG_ID TPMI_ALG_SYM_MODE_VALUES[] = {
#if ALG_CMAC
    TPM_ALG_CMAC,
#endif  // ALG_CMAC
#if ALG_CTR
    TPM_ALG_CTR,
#endif  // ALG_CTR
#if ALG_OFB
    TPM_ALG_OFB,
#endif  // ALG_OFB
#if ALG_CBC
    TPM_ALG_CBC,
#endif  // ALG_CBC
#if ALG_CFB
    TPM_ALG_CFB,
#endif  // ALG_CFB
#if ALG_ECB
    TPM_ALG_ECB,
#endif  // ALG_ECB
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_SYM_MODE Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SYM_MODE_Plus_MarshalUnmarshal(
    TPMI_ALG_SYM_MODE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SYM_MODE_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SYM_MODE_VALUES),
                                       TPM_RC_MODE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_MODE;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_SYM_MODE_MarshalUnmarshal(
    TPMI_ALG_SYM_MODE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SYM_MODE_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SYM_MODE_VALUES) - 1,
                                       TPM_RC_MODE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_MODE;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_SYM_MODE,)

const TPM_ALG_ID TPMI_ALG_KDF_VALUES[] = {
#if ALG_MGF1
    TPM_ALG_MGF1,
#endif  // ALG_MGF1
#if ALG_KDF1_SP800_56A
    TPM_ALG_KDF1_SP800_56A,
#endif  // ALG_KDF1_SP800_56A
#if ALG_KDF2
    TPM_ALG_KDF2,
#endif  // ALG_KDF2
#if ALG_KDF1_SP800_108
    TPM_ALG_KDF1_SP800_108,
#endif  // ALG_KDF1_SP800_108
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_KDF Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_KDF_Plus_MarshalUnmarshal(
    TPMI_ALG_KDF* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_KDF_VALUES,
                                       ARRAYSIZE(TPMI_ALG_KDF_VALUES),
                                       TPM_RC_KDF);
}
TPM_RC
TPMI_ALG_KDF_MarshalUnmarshal(
    TPMI_ALG_KDF* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_KDF_VALUES,
                                       ARRAYSIZE(TPMI_ALG_KDF_VALUES) - 1,
                                       TPM_RC_KDF);
}

const TPM_ALG_ID TPMI_ALG_SIG_SCHEME_VALUES[] = {
#if ALG_HMAC
    TPM_ALG_HMAC,
#endif  // ALG_HMAC
#if ALG_RSASSA
    TPM_ALG_RSASSA,
#endif  // ALG_RSASSA
#if ALG_RSAPSS
    TPM_ALG_RSAPSS,
#endif  // ALG_RSAPSS
#if ALG_ECDSA
    TPM_ALG_ECDSA,
#endif  // ALG_ECDSA
#if ALG_ECDAA
    TPM_ALG_ECDAA,
#endif  // ALG_ECDAA
#if ALG_SM2
    TPM_ALG_SM2,
#endif  // ALG_SM2
#if ALG_ECSCHNORR
    TPM_ALG_ECSCHNORR,
#endif  // ALG_ECSCHNORR
#if ALG_EDDSA
    TPM_ALG_EDDSA,
#endif  // ALG_EDDSA
#if ALG_EDDSA_PH
    TPM_ALG_HASH_EDDSA,
#endif  // ALG_EDDSA_PH
#if ALG_LMS
    TPM_ALG_LMS,
#endif  // ALG_LMS
#if ALG_XMSS
    TPM_ALG_XMSS,
#endif  // ALG_XMSS
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_SIG_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_SIG_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SIG_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SIG_SCHEME_VALUES),
                                       TPM_RC_SCHEME);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SCHEME;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_SIG_SCHEME_MarshalUnmarshal(
    TPMI_ALG_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_SIG_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_SIG_SCHEME_VALUES) - 1,
                                       TPM_RC_SCHEME);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SCHEME;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_SIG_SCHEME,)

const TPM_ALG_ID TPMI_ALG_KEY_EXCHANGE_VALUES[] = {
#if ALG_ECDH
    TPM_ALG_ECDH,
#endif  // ALG_ECDH
#if ALG_SM2
    TPM_ALG_SM2,
#endif  // ALG_SM2
#if ALG_ECMQV
    TPM_ALG_ECMQV,
#endif  // ALG_ECMQV
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ECC_KEY_EXCHANGE Type" (Part 2: Structures)
TPM_RC
TPMI_ECC_KEY_EXCHANGE_Plus_MarshalUnmarshal(
    TPMI_ECC_KEY_EXCHANGE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_KEY_EXCHANGE_VALUES,
                                       ARRAYSIZE(TPMI_ALG_KEY_EXCHANGE_VALUES),
                                       TPM_RC_SCHEME);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
           result = TPM_RC_SCHEME;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ECC_KEY_EXCHANGE_MarshalUnmarshal(
    TPMI_ECC_KEY_EXCHANGE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_KEY_EXCHANGE_VALUES,
                                       ARRAYSIZE(TPMI_ALG_KEY_EXCHANGE_VALUES) - 1,
                                       TPM_RC_SCHEME);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
           result = TPM_RC_SCHEME;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ECC_KEY_EXCHANGE,)

// Table "Definition of TPMI_ST_COMMAND_TAG Type" (Part 2: Structures)
TPM_RC
TPMI_ST_COMMAND_TAG_MarshalUnmarshal(
    TPMI_ST_COMMAND_TAG* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
        case TPM_ST_NO_SESSIONS:
        case TPM_ST_SESSIONS:
            break;
        default:
            return TPM_RC_BAD_TAG;
    }

    return TPM_RC_SUCCESS;
}

const TPM_ALG_ID TPMI_ALG_MAC_SCHEME_VALUES[] = {
#if ALG_SHA1
    TPM_ALG_SHA1,
#endif  // ALG_SHA1
#if ALG_SHA256
    TPM_ALG_SHA256,
#endif  // ALG_SHA256
#if ALG_SHA384
    TPM_ALG_SHA384,
#endif  // ALG_SHA384
#if ALG_SHA512
    TPM_ALG_SHA512,
#endif  // ALG_SHA512
#if ALG_SHA256_192
    TPM_ALG_SHA256_192,
#endif  // ALG_SHA256_192
#if ALG_SM3_256
    TPM_ALG_SM3_256,
#endif  // ALG_SM3_256
#if ALG_SHA3_256
    TPM_ALG_SHA3_256,
#endif  // ALG_SHA3_256
#if ALG_SHA3_384
    TPM_ALG_SHA3_384,
#endif  // ALG_SHA3_384
#if ALG_SHA3_512
    TPM_ALG_SHA3_512,
#endif  // ALG_SHA3_512
#if ALG_SHAKE256_192
    TPM_ALG_SHAKE256_192,
#endif  // ALG_SHAKE256_192
#if ALG_SHAKE256_256
    TPM_ALG_SHAKE256_256,
#endif  // ALG_SHAKE256_256
#if ALG_SHAKE256_512
    TPM_ALG_SHAKE256_512,
#endif  // ALG_SHAKE256_512
#if ALG_CMAC
    TPM_ALG_CMAC,
#endif  // ALG_CMAC
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_MAC_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_MAC_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_MAC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_MAC_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_MAC_SCHEME_VALUES),
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
           result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_MAC_SCHEME_MarshalUnmarshal(
    TPMI_ALG_MAC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_MAC_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_MAC_SCHEME_VALUES) - 1,
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
           result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_MAC_SCHEME,)

const TPM_ALG_ID TPMI_ALG_CIPHER_MODE_VALUES[] = {
#if ALG_CTR
    TPM_ALG_CTR,
#endif  // ALG_CTR
#if ALG_OFB
    TPM_ALG_OFB,
#endif  // ALG_OFB
#if ALG_CBC
    TPM_ALG_CBC,
#endif  // ALG_CBC
#if ALG_CFB
    TPM_ALG_CFB,
#endif  // ALG_CFB
#if ALG_ECB
    TPM_ALG_ECB,
#endif  // ALG_ECB
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_CIPHER_MODE Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_CIPHER_MODE_Plus_MarshalUnmarshal(
    TPMI_ALG_CIPHER_MODE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_CIPHER_MODE_VALUES,
                                       ARRAYSIZE(TPMI_ALG_CIPHER_MODE_VALUES),
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_CIPHER_MODE_MarshalUnmarshal(
    TPMI_ALG_CIPHER_MODE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_CIPHER_MODE_VALUES,
                                       ARRAYSIZE(TPMI_ALG_CIPHER_MODE_VALUES) - 1,
                                       TPM_RC_SYMMETRIC);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_SYMMETRIC;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_CIPHER_MODE,)

// Table "Definition of TPMS_EMPTY Structure" (Part 2: Structures)
TPM_RC
TPMS_EMPTY_MarshalUnmarshal(
    TPMS_EMPTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    NOT_REFERENCED(target);
    NOT_REFERENCED(buffer);
    NOT_REFERENCED(size);
    NOT_REFERENCED(marshal);
    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_ALGORITHM_DESCRIPTION Structure" (Part 2: Structures)
TPM_RC TPMS_ALGORITHM_DESCRIPTION_MarshalUnmarshal(
    TPMS_ALGORITHM_DESCRIPTION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(&target->alg, buffer, size, TRUE));
    // algorithm ID validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(
        TPMA_ALGORITHM_MarshalUnmarshal(&target->attributes, buffer, size, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_HA Union" (Part 2: Structures)
TPM_RC
TPMU_HA_MarshalUnmarshal(
    TPMU_HA* target, BYTE** buffer, INT32* size, BOOL marshal, TPM_ALG_ID selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&						// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }								// libtpms added end

    switch(selector)
    {
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
#if ALG_SHA1
        case TPM_ALG_SHA1:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha1),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA1_DIGEST_SIZE);
#endif  // ALG_SHA1
#if ALG_SHA256
        case TPM_ALG_SHA256:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha256),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA256_DIGEST_SIZE);
#endif  // ALG_SHA256
#if ALG_SHA256_192
        case TPM_ALG_SHA256_192:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha256_192),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA256_192_DIGEST_SIZE);
#endif  // ALG_SHA256_192
#if ALG_SHA3_256
        case TPM_ALG_SHA3_256:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha3_256),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA3_256_DIGEST_SIZE);
#endif  // ALG_SHA3_256
#if ALG_SHA3_384
        case TPM_ALG_SHA3_384:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha3_384),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA3_384_DIGEST_SIZE);
#endif  // ALG_SHA3_384
#if ALG_SHA3_512
        case TPM_ALG_SHA3_512:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha3_512),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA3_512_DIGEST_SIZE);
#endif  // ALG_SHA3_512
#if ALG_SHA384
        case TPM_ALG_SHA384:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha384),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA384_DIGEST_SIZE);
#endif  // ALG_SHA384
#if ALG_SHA512
        case TPM_ALG_SHA512:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sha512),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHA512_DIGEST_SIZE);
#endif  // ALG_SHA512
#if ALG_SHAKE256_192
        case TPM_ALG_SHAKE256_192:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->shake256_192),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHAKE256_192_DIGEST_SIZE);
#endif  // ALG_SHAKE256_192
#if ALG_SHAKE256_256
        case TPM_ALG_SHAKE256_256:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->shake256_256),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHAKE256_256_DIGEST_SIZE);
#endif  // ALG_SHAKE256_256
#if ALG_SHAKE256_512
        case TPM_ALG_SHAKE256_512:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->shake256_512),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SHAKE256_512_DIGEST_SIZE);
#endif  // ALG_SHAKE256_512
#if ALG_SM3_256
        case TPM_ALG_SM3_256:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->sm3_256),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)SM3_256_DIGEST_SIZE);
#endif  // ALG_SM3_256
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_HA)

// Table "Definition of TPMT_HA Structure" (Part 2: Structures)
TPM_RC
TPMT_HA_Plus_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_Plus_MarshalUnmarshal(
        &(target->hashAlg), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_HA_MarshalUnmarshal(
        &(target->digest), buffer, size, marshal, target->hashAlg));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_HA_MarshalUnmarshal(TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_HASH_MarshalUnmarshal(&(target->hashAlg), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_HA_MarshalUnmarshal(
        &(target->digest), buffer, size, marshal, target->hashAlg));

    return TPM_RC_SUCCESS;
}

// Internal helper that marshals/unmarshals a generic 2B of a given max size.
TPM_RC
TPM2B_MarshalUnmarshal(
    TPM2B* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 maxSize)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->size), buffer, size, marshal));
    if((target->size > maxSize))
    {
        return TPM_RC_SIZE;
    }

    RETURN_IF_NOT_SUCCESS(BYTE_Array_MarshalUnmarshal(
        (BYTE*)&(target->buffer), buffer, size, marshal, (INT32)target->size));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_DIGEST Structure" (Part 2: Structures)
TPM_RC TPM2B_DIGEST_MarshalUnmarshal(
    TPM2B_DIGEST* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMU_HA) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(&target->b, buffer, size, marshal, sizeof(TPMU_HA));
}

// Table "Definition of TPM2B_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_DATA_MarshalUnmarshal(
    TPM2B_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMT_HA) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(&target->b, buffer, size, marshal, sizeof(TPMT_HA));
}

// Table "Definition of TPM2B_NONCE Structure" (Part 2: Structures)
TPM_RC TPM2B_NONCE_MarshalUnmarshal(
    TPM2B_NONCE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM2B_DIGEST_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPM2B_AUTH Structure" (Part 2: Structures)
TPM_RC TPM2B_AUTH_MarshalUnmarshal(
    TPM2B_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM2B_DIGEST_MarshalUnmarshal(target, buffer, size, marshal);
}

// Table "Definition of TPM2B_EVENT Structure" (Part 2: Structures)
TPM_RC TPM2B_EVENT_MarshalUnmarshal(
    TPM2B_EVENT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(1024 <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(&target->b, buffer, size, marshal, 1024);
}

// Table "Definition of TPM2B_MAX_BUFFER Structure" (Part 2: Structures)
TPM_RC TPM2B_MAX_BUFFER_MarshalUnmarshal(
    TPM2B_MAX_BUFFER* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_DIGEST_BUFFER <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_DIGEST_BUFFER);
}

// Table "Definition of TPM2B_MAX_NV_BUFFER Structure" (Part 2: Structures)
TPM_RC TPM2B_MAX_NV_BUFFER_MarshalUnmarshal(
    TPM2B_MAX_NV_BUFFER* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_NV_BUFFER_SIZE <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_NV_BUFFER_SIZE);
}

// Table "Definition of TPM2B_TIMEOUT Structure" (Part 2: Structures)
TPM_RC TPM2B_TIMEOUT_MarshalUnmarshal(
    TPM2B_TIMEOUT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(UINT64) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(&target->b, buffer, size, marshal, sizeof(UINT64));
}

// Table "Definition of TPM2B_IV Structure" (Part 2: Structures)
TPM_RC TPM2B_IV_MarshalUnmarshal(
    TPM2B_IV* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_SYM_BLOCK_SIZE <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_SYM_BLOCK_SIZE);
}

// Table "Definition of TPM2B_VENDOR_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPM2B_VENDOR_PROPERTY_MarshalUnmarshal(
    TPM2B_VENDOR_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(512 <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(&target->b, buffer, size, marshal, 512);
}

// Table "Definition of TPM2B_NAME Structure" (Part 2: Structures)
TPM_RC TPM2B_NAME_MarshalUnmarshal(
    TPM2B_NAME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMU_NAME) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMU_NAME));
}

// Table "Definition of TPMS_PCR_SELECT Structure" (Part 2: Structures)
TPM_RC
TPMS_PCR_SELECT_MarshalUnmarshal(
    TPMS_PCR_SELECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT8_MarshalUnmarshal(&(target->sizeofSelect), buffer, size, marshal));
    if((target->sizeofSelect < PCR_SELECT_MIN)
       || (target->sizeofSelect > PCR_SELECT_MAX))
    {
        return TPM_RC_VALUE;
    }
    RETURN_IF_NOT_SUCCESS(BYTE_Array_MarshalUnmarshal((BYTE*)&(target->pcrSelect),
                                                      buffer,
                                                      size,
                                                      marshal,
                                                      (INT32)target->sizeofSelect));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_PCR_SELECTION Structure" (Part 2: Structures)
TPM_RC
TPMS_PCR_SELECTION_MarshalUnmarshal(
    TPMS_PCR_SELECTION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->hash), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(
        UINT8_MarshalUnmarshal(&(target->sizeofSelect), buffer, size, marshal));
    if((target->sizeofSelect < PCR_SELECT_MIN
        || (target->sizeofSelect > PCR_SELECT_MAX)))
    {
        return TPM_RC_VALUE;
    }
    RETURN_IF_NOT_SUCCESS(BYTE_Array_MarshalUnmarshal((BYTE*)&(target->pcrSelect),
                                                      buffer,
                                                      size,
                                                      marshal,
                                                      (INT32)target->sizeofSelect));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMT_TK_CREATION Structure" (Part 2: Structures)
TPM_RC
TPMT_TK_CREATION_MarshalUnmarshal(
    TPMT_TK_CREATION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->tag), buffer, size, marshal));
    if(target->tag != TPM_ST_CREATION)
    {
        return TPM_RC_TAG;
    }
    RETURN_IF_NOT_SUCCESS(TPMI_RH_HIERARCHY_MarshalUnmarshal(
        &(target->hierarchy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->digest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMT_TK_VERIFIED Structure" (Part 2: Structures)
TPM_RC
TPMT_TK_VERIFIED_MarshalUnmarshal(
    TPMT_TK_VERIFIED* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->tag), buffer, size, marshal));
    if(target->tag != TPM_ST_VERIFIED)
    {
        return TPM_RC_TAG;
    }
    RETURN_IF_NOT_SUCCESS(TPMI_RH_HIERARCHY_MarshalUnmarshal(
        &(target->hierarchy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->digest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMT_TK_AUTH Structure" (Part 2: Structures)
TPM_RC
TPMT_TK_AUTH_MarshalUnmarshal(
    TPMT_TK_AUTH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->tag), buffer, size, marshal));
    if(target->tag != TPM_ST_AUTH_SIGNED && target->tag != TPM_ST_AUTH_SECRET)
    {
        return TPM_RC_TAG;
    }
    RETURN_IF_NOT_SUCCESS(TPMI_RH_HIERARCHY_MarshalUnmarshal(
        &(target->hierarchy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->digest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMT_TK_HASHCHECK Structure" (Part 2: Structures)
TPM_RC
TPMT_TK_HASHCHECK_MarshalUnmarshal(
    TPMT_TK_HASHCHECK* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->tag), buffer, size, marshal));
    if(target->tag != TPM_ST_HASHCHECK)
    {
        return TPM_RC_TAG;
    }
    RETURN_IF_NOT_SUCCESS(TPMI_RH_HIERARCHY_MarshalUnmarshal(
        &(target->hierarchy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->digest), buffer, size, marshal));

    ;
    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_ALG_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPMS_ALG_PROPERTY_MarshalUnmarshal(
    TPMS_ALG_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->alg), buffer, size, TRUE));
    // algorithm ID validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(TPMA_ALGORITHM_MarshalUnmarshal(
        &(target->algProperties), buffer, size, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_TAGGED_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPMS_TAGGED_PROPERTY_MarshalUnmarshal(
    TPMS_TAGGED_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    //pAssert_RC(marshal); // libtpms fixed: unmarshalling also required
    //UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->property), buffer, size, TRUE));
    // property validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->value), buffer, size, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_TAGGED_PCR_SELECT Structure" (Part 2: Structures)
TPM_RC TPMS_TAGGED_PCR_SELECT_MarshalUnmarshal(
    TPMS_TAGGED_PCR_SELECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->tag), buffer, size, TRUE));
    // property validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(
        UINT8_MarshalUnmarshal(&(target->sizeofSelect), buffer, size, TRUE));
    if(target->sizeofSelect > ARRAYSIZE(target->pcrSelect))
    {
        return TPM_RC_VALUE;
    }
    RETURN_IF_NOT_SUCCESS(BYTE_Array_MarshalUnmarshal((BYTE*)&(target->pcrSelect),
                                                      buffer,
                                                      size,
                                                      TRUE,
                                                      (INT32)target->sizeofSelect));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_TAGGED_POLICY Structure" (Part 2: Structures)
TPM_RC TPMS_TAGGED_POLICY_MarshalUnmarshal(
    TPMS_TAGGED_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->handle), buffer, size, marshal));
    // handle validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(TPMT_HA_FlaggedMarshalUnmarshal(
        &(target->policyHash), buffer, size, marshal, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_ACT_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_ACT_DATA_MarshalUnmarshal(
    TPMS_ACT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->handle), buffer, size, marshal));
    // handle validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->timeout), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPMA_ACT_MarshalUnmarshal(&(target->attributes), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

#if SEC_CHANNEL_SUPPORT
// Table "Definition of TPMS_SPDM_SESSION_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_SPDM_SESSION_INFO_MarshalUnmarshal(
    TPMS_SPDM_SESSION_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->reqKeyName), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->tpmKeyName), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}
#endif

// Table "Definition of TPML_CC Structure" (Part 2: Structures)
TPM_RC
TPML_CC_MarshalUnmarshal(TPML_CC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > MAX_CAP_CC)
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPM_CC_Array_MarshalUnmarshal((TPM_CC*)&(target->commandCodes),
                                      buffer,
                                      size,
                                      marshal,
                                      (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_CCA Structure" (Part 2: Structures)
TPM_RC TPML_CCA_MarshalUnmarshal(
    TPML_CCA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->commandAttributes))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPMA_CC_Array_MarshalUnmarshal((TPMA_CC*)&(target->commandAttributes),
                                       buffer,
                                       size,
                                       marshal,
                                       (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_ALG Structure" (Part 2: Structures)
TPM_RC
TPML_ALG_MarshalUnmarshal(TPML_ALG* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > MAX_ALG_LIST_SIZE)
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPM_ALG_ID_Array_MarshalUnmarshal((TPM_ALG_ID*)&(target->algorithms),
                                          buffer,
                                          size,
                                          marshal,
                                          (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_HANDLE Structure" (Part 2: Structures)
TPM_RC TPML_HANDLE_MarshalUnmarshal(
    TPML_HANDLE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->handle))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPM_HANDLE_Array_MarshalUnmarshal(
        (TPM_HANDLE*)&(target->handle), buffer, size, marshal, (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_DIGEST Structure" (Part 2: Structures)
TPM_RC
TPML_DIGEST_MarshalUnmarshal(
    TPML_DIGEST* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > 8)
    {
        return TPM_RC_SIZE;
    }
    // Special case for unmarshalling only: count must be at least 2.
    if(!marshal && target->count < 2)
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_Array_MarshalUnmarshal((TPM2B_DIGEST*)&(target->digests),
                                            buffer,
                                            size,
                                            marshal,
                                            (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_DIGEST_VALUES Structure" (Part 2: Structures)
TPM_RC
TPML_DIGEST_VALUES_MarshalUnmarshal(
    TPML_DIGEST_VALUES* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > HASH_COUNT)
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPMT_HA_Array_FlaggedMarshalUnmarshal((TPMT_HA*)&(target->digests),
                                              buffer,
                                              size,
                                              marshal,
                                              0,
                                              (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_PCR_SELECTION Structure" (Part 2: Structures)
TPM_RC
TPML_PCR_SELECTION_MarshalUnmarshal(
    TPML_PCR_SELECTION* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > HASH_COUNT)
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPMS_PCR_SELECTION_Array_MarshalUnmarshal(
        (TPMS_PCR_SELECTION*)&(target->pcrSelections),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_ALG_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_ALG_PROPERTY_MarshalUnmarshal(
    TPML_ALG_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->algProperties))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPMS_ALG_PROPERTY_Array_MarshalUnmarshal(
        (TPMS_ALG_PROPERTY*)&(target->algProperties),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_TAGGED_TPM_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_TAGGED_TPM_PROPERTY_MarshalUnmarshal(
    TPML_TAGGED_TPM_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->tpmProperty))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPMS_TAGGED_PROPERTY_Array_MarshalUnmarshal(
        (TPMS_TAGGED_PROPERTY*)&(target->tpmProperty),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_TAGGED_PCR_PROPERTY Structure" (Part 2: Structures)
TPM_RC TPML_TAGGED_PCR_PROPERTY_MarshalUnmarshal(
    TPML_TAGGED_PCR_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->pcrProperty))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPMS_TAGGED_PCR_SELECT_Array_MarshalUnmarshal(
        (TPMS_TAGGED_PCR_SELECT*)&(target->pcrProperty),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_ECC_CURVE Structure" (Part 2: Structures)
TPM_RC TPML_ECC_CURVE_MarshalUnmarshal(
    TPML_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->eccCurves))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPM_ECC_CURVE_Array_MarshalUnmarshal((TPM_ECC_CURVE*)&(target->eccCurves),
                                             buffer,
                                             size,
                                             marshal,
                                             (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_TAGGED_POLICY Structure" (Part 2: Structures)
TPM_RC TPML_TAGGED_POLICY_MarshalUnmarshal(
    TPML_TAGGED_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->policies))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPMS_TAGGED_POLICY_Array_MarshalUnmarshal(
        (TPMS_TAGGED_POLICY*)&(target->policies),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_ACT_DATA Structure" (Part 2: Structures)
TPM_RC TPML_ACT_DATA_MarshalUnmarshal(
    TPML_ACT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->actData))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPMS_ACT_DATA_Array_MarshalUnmarshal((TPMS_ACT_DATA*)&(target->actData),
                                             buffer,
                                             size,
                                             marshal,
                                             (INT32)target->count));

    return TPM_RC_SUCCESS;
}

#if SEC_CHANNEL_SUPPORT
// Table "Definition of TPML_PUB_KEY Structure" (Part 2: Structures)
TPM_RC TPML_PUB_KEY_MarshalUnmarshal(
    TPML_PUB_KEY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->pubKeys))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(
        TPM2B_PUBLIC_Array_FlaggedMarshalUnmarshal((TPM2B_PUBLIC*)&(target->pubKeys),
                                                   buffer,
                                                   size,
                                                   marshal,
                                                   TRUE,
                                                   (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPML_SPDM_SESSION_INFO Structure" (Part 2: Structures)
TPM_RC TPML_SPDM_SESSION_INFO_MarshalUnmarshal(
    TPML_SPDM_SESSION_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > ARRAYSIZE(target->spdmSessionInfo))
    {
        return TPM_RC_SIZE;
    }
    RETURN_IF_NOT_SUCCESS(TPMS_SPDM_SESSION_INFO_Array_MarshalUnmarshal(
        (TPMS_SPDM_SESSION_INFO*)&(target->spdmSessionInfo),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}
#endif  // SEC_CHANNEL_SUPPORT

// Table "Definition of TPML_VENDOR_PROPERTY Structure" (Part 2: Structures)
TPM_RC
TPML_VENDOR_PROPERTY_MarshalUnmarshal(
    TPML_VENDOR_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->count), buffer, size, marshal));
    if(target->count > MAX_VENDOR_PROPERTY)
    {
        return TPM_RC_VALUE;
    }
    RETURN_IF_NOT_SUCCESS(TPM2B_VENDOR_PROPERTY_Array_MarshalUnmarshal(
        (TPM2B_VENDOR_PROPERTY*)&(target->vendorData),
        buffer,
        size,
        marshal,
        (INT32)target->count));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_CAPABILITIES Union" (Part 2: Structures)
TPM_RC TPMU_CAPABILITIES_MarshalUnmarshal(TPMU_CAPABILITIES* target,
                                          BYTE**             buffer,
                                          INT32*             size,
                                          BOOL               marshal,
                                          TPM_CAP            selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
        case TPM_CAP_ALGS:
            return TPML_ALG_PROPERTY_MarshalUnmarshal(
                &(target->algorithms), buffer, size, marshal);
        case TPM_CAP_HANDLES:
            return TPML_HANDLE_MarshalUnmarshal(
                &(target->handles), buffer, size, marshal);
        case TPM_CAP_COMMANDS:
            return TPML_CCA_MarshalUnmarshal(
                &(target->command), buffer, size, marshal);
        case TPM_CAP_PP_COMMANDS:
            return TPML_CC_MarshalUnmarshal(
                &(target->ppCommands), buffer, size, marshal);
        case TPM_CAP_AUDIT_COMMANDS:
            return TPML_CC_MarshalUnmarshal(
                &(target->auditCommands), buffer, size, marshal);
        case TPM_CAP_PCRS:
            return TPML_PCR_SELECTION_MarshalUnmarshal(
                &(target->assignedPCR), buffer, size, marshal);
        case TPM_CAP_TPM_PROPERTIES:
            return TPML_TAGGED_TPM_PROPERTY_MarshalUnmarshal(
                &(target->tpmProperties), buffer, size, marshal);
        case TPM_CAP_PCR_PROPERTIES:
            return TPML_TAGGED_PCR_PROPERTY_MarshalUnmarshal(
                &(target->pcrProperties), buffer, size, marshal);
#if ALG_ECC
        case TPM_CAP_ECC_CURVES:
            return TPML_ECC_CURVE_MarshalUnmarshal(
                &(target->eccCurves), buffer, size, marshal);
#endif  // ALG_ECC
        case TPM_CAP_AUTH_POLICIES:
            return TPML_TAGGED_POLICY_MarshalUnmarshal(
                &(target->authPolicies), buffer, size, marshal);
        case TPM_CAP_ACT:
            return TPML_ACT_DATA_MarshalUnmarshal(
                &(target->actData), buffer, size, marshal);
#if SEC_CHANNEL_SUPPORT
        case TPM_CAP_PUB_KEYS:
            return TPML_PUB_KEY_MarshalUnmarshal(
                &(target->pubKeys), buffer, size, marshal);
        case TPM_CAP_SPDM_SESSION_INFO:
            return TPML_SPDM_SESSION_INFO_MarshalUnmarshal(
                &(target->spdmSessionInfo), buffer, size, marshal);
#endif  // SEC_CHANNEL_SUPPORT
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMS_CAPABILITY_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_CAPABILITY_DATA_MarshalUnmarshal(
    TPMS_CAPABILITY_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    RETURN_IF_NOT_SUCCESS(
        TPM_CAP_MarshalUnmarshal(&(target->capability), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_CAPABILITIES_MarshalUnmarshal(
        &(target->data), buffer, size, marshal, (UINT32)target->capability));

    return TPM_RC_SUCCESS;
}

// Defined in an additional Capabilities registry
TPM_RC
TPMU_SET_CAPABILITIES_MarshalUnmarshal(TPMU_SET_CAPABILITIES* target,
                                       BYTE**                 buffer,
                                       INT32*                 size,
                                       BOOL                   marshal,
                                       TPM_CAP                selector)
{
    // No settable capabilities are currently defined in the reference code.
    NOT_REFERENCED(target);
    NOT_REFERENCED(buffer);
    NOT_REFERENCED(size);
    NOT_REFERENCED(selector);
    NOT_REFERENCED(marshal);
    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMS_SET_CAPABILITY_DATA Structure" (Part 2: Structures)
TPM_RC
TPMS_SET_CAPABILITY_DATA_MarshalUnmarshal(
    TPMS_SET_CAPABILITY_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM_CAP_MarshalUnmarshal(&target->setCapability, buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SET_CAPABILITIES_MarshalUnmarshal(
        &target->data, buffer, size, marshal, (UINT32)target->setCapability));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_SET_CAPABILITY_DATA Structure" (Part 2: Structures)
TPM_RC
TPM2B_SET_CAPABILITY_DATA_MarshalUnmarshal(
    TPM2B_SET_CAPABILITY_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(TPMS_SET_CAPABILITY_DATA_MarshalUnmarshal(
        &target->setCapabilityData, buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_CLOCK_INFO Structure" (Part 2: Structures)
TPM_RC
TPMS_CLOCK_INFO_MarshalUnmarshal(
    TPMS_CLOCK_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT64_MarshalUnmarshal(&(target->clock), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->resetCount), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->restartCount), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPMI_YES_NO_MarshalUnmarshal(&(target->safe), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_TIME_INFO Structure" (Part 2: Structures)
TPM_RC
TPMS_TIME_INFO_MarshalUnmarshal(
    TPMS_TIME_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT64_MarshalUnmarshal(&(target->time), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMS_CLOCK_INFO_MarshalUnmarshal(
        &(target->clockInfo), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_TIME_ATTEST_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_TIME_ATTEST_INFO_MarshalUnmarshal(
    TPMS_TIME_ATTEST_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMS_TIME_INFO_MarshalUnmarshal(&(target->time), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT64_MarshalUnmarshal(&(target->firmwareVersion), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_CERTIFY_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_CERTIFY_INFO_MarshalUnmarshal(
    TPMS_CERTIFY_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->name), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->qualifiedName), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_QUOTE_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_QUOTE_INFO_MarshalUnmarshal(
    TPMS_QUOTE_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPML_PCR_SELECTION_MarshalUnmarshal(
        &(target->pcrSelect), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->pcrDigest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_COMMAND_AUDIT_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_COMMAND_AUDIT_INFO_MarshalUnmarshal(
    TPMS_COMMAND_AUDIT_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT64_MarshalUnmarshal(&(target->auditCounter), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->digestAlg), buffer, size, marshal));
    // algorithm ID validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->auditDigest), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_DIGEST_MarshalUnmarshal(
        &(target->commandDigest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_SESSION_AUDIT_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_SESSION_AUDIT_INFO_MarshalUnmarshal(
    TPMS_SESSION_AUDIT_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_YES_NO_MarshalUnmarshal(
        &(target->exclusiveSession), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_DIGEST_MarshalUnmarshal(
        &(target->sessionDigest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_CREATION_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_CREATION_INFO_MarshalUnmarshal(
    TPMS_CREATION_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->objectName), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_DIGEST_MarshalUnmarshal(
        &(target->creationHash), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_NV_CERTIFY_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_NV_CERTIFY_INFO_MarshalUnmarshal(
    TPMS_NV_CERTIFY_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->indexName), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->offset), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_MAX_NV_BUFFER_MarshalUnmarshal(
        &(target->nvContents), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_NV_DIGEST_CERTIFY_INFO Structure" (Part 2: Structures)
TPM_RC TPMS_NV_DIGEST_CERTIFY_INFO_MarshalUnmarshal(
    TPMS_NV_DIGEST_CERTIFY_INFO* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->indexName), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->nvDigest), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_ATTEST Union" (Part 2: Structures)
TPM_RC TPMU_ATTEST_MarshalUnmarshal(
    TPMU_ATTEST* target, BYTE** buffer, INT32* size, BOOL marshal, TPM_ST selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
        case TPM_ST_ATTEST_CERTIFY:
            return TPMS_CERTIFY_INFO_MarshalUnmarshal(
                &(target->certify), buffer, size, marshal);
        case TPM_ST_ATTEST_CREATION:
            return TPMS_CREATION_INFO_MarshalUnmarshal(
                &(target->creation), buffer, size, marshal);
        case TPM_ST_ATTEST_QUOTE:
            return TPMS_QUOTE_INFO_MarshalUnmarshal(
                &(target->quote), buffer, size, marshal);
        case TPM_ST_ATTEST_COMMAND_AUDIT:
            return TPMS_COMMAND_AUDIT_INFO_MarshalUnmarshal(
                &(target->commandAudit), buffer, size, marshal);
        case TPM_ST_ATTEST_SESSION_AUDIT:
            return TPMS_SESSION_AUDIT_INFO_MarshalUnmarshal(
                &(target->sessionAudit), buffer, size, marshal);
        case TPM_ST_ATTEST_TIME:
            return TPMS_TIME_ATTEST_INFO_MarshalUnmarshal(
                &(target->time), buffer, size, marshal);
        case TPM_ST_ATTEST_NV:
            return TPMS_NV_CERTIFY_INFO_MarshalUnmarshal(
                &(target->nv), buffer, size, marshal);
        case TPM_ST_ATTEST_NV_DIGEST:
            return TPMS_NV_DIGEST_CERTIFY_INFO_MarshalUnmarshal(
                &(target->nvDigest), buffer, size, marshal);
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMS_ATTEST Structure" (Part 2: Structures)
TPM_RC TPMS_ATTEST_MarshalUnmarshal(
    TPMS_ATTEST* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->magic), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->type), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->qualifiedSigner), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DATA_MarshalUnmarshal(&(target->extraData), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPMS_CLOCK_INFO_MarshalUnmarshal(&(target->clockInfo), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        UINT64_MarshalUnmarshal(&(target->firmwareVersion), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(TPMU_ATTEST_MarshalUnmarshal(
        &(target->attested), buffer, size, TRUE, (UINT32)target->type));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_ATTEST Structure" (Part 2: Structures)
TPM_RC TPM2B_ATTEST_MarshalUnmarshal(
    TPM2B_ATTEST* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->t.size), buffer, size, marshal));
    // if size equal to 0, the rest of the structure is a zero buffer
    RETURN_IF_NOT_SUCCESS(
        BYTE_Array_MarshalUnmarshal((BYTE*)&(target->t.attestationData),
                                    buffer,
                                    size,
                                    marshal,
                                    (INT32)target->t.size));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_AUTH_COMMAND Structure" (Part 2: Structures)
TPM_RC
TPMS_AUTH_COMMAND_MarshalUnmarshal(
    TPMS_AUTH_COMMAND* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_SH_AUTH_SESSION_FlaggedMarshalUnmarshal(
        &(target->sessionHandle), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_NONCE_MarshalUnmarshal(&(target->nonce), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMA_SESSION_MarshalUnmarshal(
        &(target->sessionAttributes), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_AUTH_MarshalUnmarshal(&(target->hmac), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_AUTH_RESPONSE Structure" (Part 2: Structures)
TPM_RC TPMS_AUTH_RESPONSE_MarshalUnmarshal(
    TPMS_AUTH_RESPONSE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_NONCE_MarshalUnmarshal(&(target->nonce), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMA_SESSION_MarshalUnmarshal(
        &(target->sessionAttributes), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_AUTH_MarshalUnmarshal(&(target->hmac), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMI_AES_KEY_BITS Type" (Part 2: Structures)
TPM_RC
TPMI_AES_KEY_BITS_MarshalUnmarshal(
    TPMI_AES_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added

    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));

    switch(*target)
    {
#if AES_128
        case 128:
#endif  // AES_128
#if AES_192
        case 192:
#endif  // AES_192
#if AES_256
        case 256:
#endif  // AES_256
            break;
        default:
            return TPM_RC_VALUE;
    }
				// libtpms added begin
    if (!marshal &&
        !RuntimeAlgorithmKeySizeCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                             TPM_ALG_AES,
                                             *target,
                                             g_RuntimeProfile.stateFormatLevel)) {
        *target = orig_target;
        return TPM_RC_VALUE;
    }				// libtpms added end

    return TPM_RC_SUCCESS;
}
UNMARSHAL(TPMI_AES_KEY_BITS)

// Table "Definition of TPMI_SM4_KEY_BITS Type" (Part 2: Structures)
TPM_RC
TPMI_SM4_KEY_BITS_MarshalUnmarshal(
    TPMI_SM4_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added

    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
#if SM4_128
        case 128:
#endif  // SM4_128
            break;
        default:
            return TPM_RC_VALUE;
    }
				// libtpms added begin
    if (!marshal &&
        !RuntimeAlgorithmKeySizeCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                             TPM_ALG_SM4,
                                             *target,
                                             g_RuntimeProfile.stateFormatLevel)) {
        *target = orig_target;
        return TPM_RC_VALUE;
    }				// libtpms added end

    return TPM_RC_SUCCESS;
}
UNMARSHAL(TPMI_SM4_KEY_BITS)

// Table "Definition of TPMI_CAMELLIA_KEY_BITS Type" (Part 2: Structures)
TPM_RC
TPMI_CAMELLIA_KEY_BITS_MarshalUnmarshal(
    TPMI_CAMELLIA_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added

    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));

    switch(*target)
    {
#if CAMELLIA_128
        case 128:
#endif  // CAMELLIA_128
#if CAMELLIA_192
        case 192:
#endif  // CAMELLIA_192
#if CAMELLIA_256
        case 256:
#endif  // CAMELLIA_256
            break;
        default:
            return TPM_RC_VALUE;
    }
				// libtpms added begin
    if (!marshal &&
        !RuntimeAlgorithmKeySizeCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                             TPM_ALG_CAMELLIA,
                                             *target,
                                             g_RuntimeProfile.stateFormatLevel)) {
        *target = orig_target;
        return TPM_RC_VALUE;
    }				// libtpms added end

    return TPM_RC_SUCCESS;
}
UNMARSHAL(TPMI_CAMELLIA_KEY_BITS)

#if ALG_TDES                // libtpms added begin
static TPM_RC
TPMI_TDES_KEY_BITS_MarshalUnmarshal(
    TPMI_TDES_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);

    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));

    switch(*target)
    {
        case 128:
        case 192:
            break;
        default:
            return TPM_RC_VALUE;
    }
    if (!marshal &&
        !RuntimeAlgorithmKeySizeCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                             TPM_ALG_TDES,
                                             *target,
                                             g_RuntimeProfile.stateFormatLevel)) {
        *target = orig_target;
        return TPM_RC_VALUE;
    }

    return TPM_RC_SUCCESS;
}
UNMARSHAL(TPMI_TDES_KEY_BITS)
#endif                        // libtpms added end

// Table "Definition of TPMU_SYM_KEY_BITS Union" (Part 2: Structures)
TPM_RC
TPMU_SYM_KEY_BITS_MarshalUnmarshal(TPMU_SYM_KEY_BITS* target,
                                   BYTE**             buffer,
                                   INT32*             size,
                                   BOOL               marshal,
                                   TPM_ALG_ID         selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&				// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }						// libtpms added end
    switch(selector)
    {
#if ALG_AES
        case TPM_ALG_AES:
            return TPMI_AES_KEY_BITS_MarshalUnmarshal(
                &(target->aes), buffer, size, marshal);
#endif  // ALG_AES
#if ALG_SM4
        case TPM_ALG_SM4:
            return TPMI_SM4_KEY_BITS_MarshalUnmarshal(
                &(target->sm4), buffer, size, marshal);
#endif  // ALG_SM4
#if ALG_CAMELLIA
        case TPM_ALG_CAMELLIA:
            return TPMI_CAMELLIA_KEY_BITS_MarshalUnmarshal(
                &(target->camellia), buffer, size, marshal);
#endif  // ALG_CAMELLIA
#if ALG_TDES                // libtpms added begin
        case TPM_ALG_TDES:
            return TPMI_TDES_KEY_BITS_MarshalUnmarshal(
                &target->tdes, buffer, size, marshal);
#endif                        // libtpms added end
#if ALG_XOR
        case TPM_ALG_XOR:
            return TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
                &(target->xor_), buffer, size, marshal, FALSE);
#endif  // ALG_XOR
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_SYM_KEY_BITS)

// Table "Definition of TPMU_SYM_MODE Union" (Part 2: Structures)
TPM_RC
TPMU_SYM_MODE_MarshalUnmarshal(TPMU_SYM_MODE* target,
                               BYTE**         buffer,
                               INT32*         size,
                               BOOL           marshal,
                               TPM_ALG_ID     selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&				// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }						// libtpms added end
    switch(selector)
    {
#if ALG_AES
        case TPM_ALG_AES:
            return TPMI_ALG_SYM_MODE_FlaggedMarshalUnmarshal(
                &(target->aes), buffer, size, marshal, TRUE);
#endif  // ALG_AES
#if ALG_SM4
        case TPM_ALG_SM4:
            return TPMI_ALG_SYM_MODE_FlaggedMarshalUnmarshal(
                &(target->sm4), buffer, size, marshal, TRUE);
#endif  // ALG_SM4
#if ALG_CAMELLIA
        case TPM_ALG_CAMELLIA:
            return TPMI_ALG_SYM_MODE_FlaggedMarshalUnmarshal(
                &(target->camellia), buffer, size, marshal, TRUE);
#endif  // ALG_CAMELLIA
#if ALG_TDES                // libtpms added begin
        case TPM_ALG_TDES:
            return TPMI_ALG_SYM_MODE_FlaggedMarshalUnmarshal(
                &target->tdes, buffer, size, marshal, TRUE);
#endif                        // libtpms added end
#if ALG_XOR
        case TPM_ALG_XOR:
            return TPM_RC_SUCCESS;
#endif  // ALG_XOR
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_SYM_MODE)

// Table "Definition of TPMT_SYM_DEF Structure" (Part 2: Structures)
TPM_RC
TPMT_SYM_DEF_Plus_MarshalUnmarshal(
    TPMT_SYM_DEF* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SYM_Plus_MarshalUnmarshal(
        &(target->algorithm), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_KEY_BITS_MarshalUnmarshal(
        &(target->keyBits), buffer, size, marshal, target->algorithm));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_MODE_MarshalUnmarshal(
        &(target->mode), buffer, size, marshal, target->algorithm));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_SYM_DEF_MarshalUnmarshal(
    TPMT_SYM_DEF* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_SYM_MarshalUnmarshal(&(target->algorithm), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_KEY_BITS_MarshalUnmarshal(
        &(target->keyBits), buffer, size, marshal, target->algorithm));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_MODE_MarshalUnmarshal(
        &(target->mode), buffer, size, marshal, target->algorithm));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMT_SYM_DEF_OBJECT Structure" (Part 2: Structures)
TPM_RC
TPMT_SYM_DEF_OBJECT_Plus_MarshalUnmarshal(
    TPMT_SYM_DEF_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SYM_OBJECT_Plus_MarshalUnmarshal(
        &(target->algorithm), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_KEY_BITS_MarshalUnmarshal(
        &(target->keyBits), buffer, size, marshal, target->algorithm));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_MODE_MarshalUnmarshal(
        &(target->mode), buffer, size, marshal, target->algorithm));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_SYM_DEF_OBJECT_MarshalUnmarshal(
    TPMT_SYM_DEF_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SYM_OBJECT_MarshalUnmarshal(
        &(target->algorithm), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_KEY_BITS_MarshalUnmarshal(
        &(target->keyBits), buffer, size, marshal, target->algorithm));
    RETURN_IF_NOT_SUCCESS(TPMU_SYM_MODE_MarshalUnmarshal(
        &(target->mode), buffer, size, marshal, target->algorithm));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_SYMCIPHER_PARMS Structure" (Part 2: Structures)
TPM_RC
TPMS_SYMCIPHER_PARMS_MarshalUnmarshal(
    TPMS_SYMCIPHER_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMT_SYM_DEF_OBJECT_FlaggedMarshalUnmarshal(
        &(target->sym), buffer, size, marshal, FALSE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_DERIVE Structure" (Part 2: Structures)
TPM_RC
TPMS_DERIVE_MarshalUnmarshal(
    TPMS_DERIVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_LABEL_MarshalUnmarshal(&(target->label), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_LABEL_MarshalUnmarshal(&(target->context), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_DERIVE Structure" (Part 2: Structures)
TPM_RC TPM2B_DERIVE_MarshalUnmarshal(
    TPM2B_DERIVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMS_DERIVE) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMS_DERIVE));
}

// Table "Definition of TPM2B_SENSITIVE_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_SENSITIVE_DATA_MarshalUnmarshal(
    TPM2B_SENSITIVE_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMU_SENSITIVE_CREATE) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMU_SENSITIVE_CREATE));
}

// Table "Definition of TPMS_SENSITIVE_CREATE Structure" (Part 2: Structures)
TPM_RC
TPMS_SENSITIVE_CREATE_MarshalUnmarshal(
    TPMS_SENSITIVE_CREATE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_AUTH_MarshalUnmarshal(&(target->userAuth), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_SENSITIVE_DATA_MarshalUnmarshal(
        &(target->data), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_SENSITIVE_CREATE Structure" (Part 2: Structures)
TPM_RC
TPM2B_SENSITIVE_CREATE_MarshalUnmarshal(
    TPM2B_SENSITIVE_CREATE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(TPMS_SENSITIVE_CREATE_MarshalUnmarshal(
        &(target->sensitive), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_SCHEME_HASH Structure" (Part 2: Structures)
TPM_RC
TPMS_SCHEME_HASH_MarshalUnmarshal(
    TPMS_SCHEME_HASH* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->hashAlg), buffer, size, marshal, FALSE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_SCHEME_ECDAA Structure" (Part 2: Structures)
TPM_RC
TPMS_SCHEME_ECDAA_MarshalUnmarshal(
    TPMS_SCHEME_ECDAA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->hashAlg), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->count), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

const TPM_ALG_ID TPMI_ALG_KEYEDHASH_SCHEME_VALUES[] = {
#if ALG_HMAC
    TPM_ALG_HMAC,
#endif  // ALG_HMAC
#if ALG_XOR
    TPM_ALG_XOR,
#endif  // ALG_XOR
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_KEYEDHASH_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_KEYEDHASH_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_KEYEDHASH_SCHEME_VALUES),
                                       TPM_RC_VALUE);
}
TPM_RC
TPMI_ALG_KEYEDHASH_SCHEME_MarshalUnmarshal(
    TPMI_ALG_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(
        target,
        buffer,
        size,
        marshal,
        TPMI_ALG_KEYEDHASH_SCHEME_VALUES,
        ARRAYSIZE(TPMI_ALG_KEYEDHASH_SCHEME_VALUES) - 1,
        TPM_RC_VALUE);
}

// Table "Definition of TPMS_SCHEME_XOR Structure" (Part 2: Structures)
TPM_RC
TPMS_SCHEME_XOR_MarshalUnmarshal(
    TPMS_SCHEME_XOR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->hashAlg), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(TPMI_ALG_KDF_FlaggedMarshalUnmarshal(
        &(target->kdf), buffer, size, marshal, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_SCHEME_KEYEDHASH Union" (Part 2: Structures)
TPM_RC
TPMU_SCHEME_KEYEDHASH_MarshalUnmarshal(TPMU_SCHEME_KEYEDHASH* target,
                                       BYTE**                 buffer,
                                       INT32*                 size,
                                       BOOL                   marshal,
                                       TPM_ALG_ID             selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    UNUSED_PARAMETER(target);
    UNUSED_PARAMETER(buffer);
    UNUSED_PARAMETER(size);
    UNUSED_PARAMETER(marshal);
    switch(selector)
    {
#if ALG_HMAC
        case TPM_ALG_HMAC:
            return TPMS_SCHEME_HMAC_MarshalUnmarshal(
                &(target->hmac), buffer, size, marshal);
#endif  // ALG_HMAC
#if ALG_XOR
        case TPM_ALG_XOR:
            return TPMS_SCHEME_XOR_MarshalUnmarshal(
                &(target->xor_), buffer, size, marshal);
#endif  // ALG_XOR
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMT_KEYEDHASH_SCHEME Structure" (Part 2: Structures)
TPM_RC
TPMT_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
    TPMT_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_KEYEDHASH_SCHEME_Plus_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SCHEME_KEYEDHASH_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_KEYEDHASH_SCHEME_MarshalUnmarshal(
    TPMT_KEYEDHASH_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_KEYEDHASH_SCHEME_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SCHEME_KEYEDHASH_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_SIG_SCHEME Union" (Part 2: Structures)
TPM_RC
TPMU_SIG_SCHEME_MarshalUnmarshal(TPMU_SIG_SCHEME* target,
                                 BYTE**           buffer,
                                 INT32*           size,
                                 BOOL             marshal,
                                 TPM_ALG_ID       selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&				// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }						// libtpms added end

    switch(selector)
    {
#if ALG_HMAC
        case TPM_ALG_HMAC:
            return TPMS_SCHEME_HMAC_MarshalUnmarshal(
                &(target->hmac), buffer, size, marshal);
#endif  // ALG_HMAC
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            return TPMS_SIG_SCHEME_RSASSA_MarshalUnmarshal(
                &(target->rsassa), buffer, size, marshal);
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            return TPMS_SIG_SCHEME_RSAPSS_MarshalUnmarshal(
                &(target->rsapss), buffer, size, marshal);
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            return TPMS_SIG_SCHEME_ECDSA_MarshalUnmarshal(
                &(target->ecdsa), buffer, size, marshal);
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            return TPMS_SIG_SCHEME_ECDAA_MarshalUnmarshal(
                &(target->ecdaa), buffer, size, marshal);
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            return TPMS_SIG_SCHEME_SM2_MarshalUnmarshal(
                &(target->sm2), buffer, size, marshal);
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            return TPMS_SIG_SCHEME_ECSCHNORR_MarshalUnmarshal(
                &(target->ecschnorr), buffer, size, marshal);
#endif  // ALG_ECSCHNORR
#if ALG_EDDSA
        case TPM_ALG_EDDSA:
            return TPMS_SIG_SCHEME_EDDSA_MarshalUnmarshal(
                &(target->eddsa), buffer, size, marshal);
#endif  // ALG_EDDSA
#if ALG_EDDSA_PH
        case TPM_ALG_HASH_EDDSA:
            return TPMS_SIG_SCHEME_HASH_EDDSA_MarshalUnmarshal(
                &(target->hash_eddsa), buffer, size, marshal);
#endif  // ALG_EDDSA_PH
#if ALG_LMS
        case TPM_ALG_LMS:
            return TPMS_SIG_SCHEME_LMS_MarshalUnmarshal(
                &(target->lms), buffer, size, marshal);
#endif  // ALG_LMS
#if ALG_XMSS
        case TPM_ALG_XMSS:
            return TPMS_SIG_SCHEME_XMSS_MarshalUnmarshal(
                &(target->xmss), buffer, size, marshal);
#endif  // ALG_XMSS
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_SIG_SCHEME)

// Table "Definition of TPMT_SIG_SCHEME Structure" (Part 2: Structures)
TPM_RC
TPMT_SIG_SCHEME_Plus_MarshalUnmarshal(
    TPMT_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SIG_SCHEME_Plus_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SIG_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_SIG_SCHEME_MarshalUnmarshal(
    TPMT_SIG_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SIG_SCHEME_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SIG_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_KDF_SCHEME Union" (Part 2: Structures)
TPM_RC
TPMU_KDF_SCHEME_MarshalUnmarshal(TPMU_KDF_SCHEME* target,
                                 BYTE**           buffer,
                                 INT32*           size,
                                 BOOL             marshal,
                                 TPM_ALG_ID       selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
#if ALG_MGF1
        case TPM_ALG_MGF1:
            return TPMS_KDF_SCHEME_MGF1_MarshalUnmarshal(
                &(target->mgf1), buffer, size, marshal);
#endif  // ALG_MGF1
#if ALG_KDF1_SP800_56A
        case TPM_ALG_KDF1_SP800_56A:
            return TPMS_KDF_SCHEME_KDF1_SP800_56A_MarshalUnmarshal(
                &(target->kdf1_sp800_56a), buffer, size, marshal);
#endif  // ALG_KDF1_SP800_56A
#if ALG_KDF2
        case TPM_ALG_KDF2:
            return TPMS_KDF_SCHEME_KDF2_MarshalUnmarshal(
                &(target->kdf2), buffer, size, marshal);
#endif  // ALG_KDF2
#if ALG_KDF1_SP800_108
        case TPM_ALG_KDF1_SP800_108:
            return TPMS_KDF_SCHEME_KDF1_SP800_108_MarshalUnmarshal(
                &(target->kdf1_sp800_108), buffer, size, marshal);
#endif  // ALG_KDF1_SP800_108
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMT_KDF_SCHEME Structure" (Part 2: Structures)
TPM_RC
TPMT_KDF_SCHEME_Plus_MarshalUnmarshal(
    TPMT_KDF_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_KDF_Plus_MarshalUnmarshal(&(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_KDF_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_KDF_SCHEME_MarshalUnmarshal(
    TPMT_KDF_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_KDF_MarshalUnmarshal(&(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_KDF_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_RSA_SCHEME Union" (Part 2: Structures)
TPM_RC
TPMU_RSA_SCHEME_MarshalUnmarshal(TPMU_RSA_SCHEME* target,
                                 BYTE**           buffer,
                                 INT32*           size,
                                 BOOL             marshal,
                                 TPM_ALG_ID       selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&				// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }						// libtpms added end

    switch(selector)
    {
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            return TPMS_SIG_SCHEME_RSASSA_MarshalUnmarshal(
                &(target->rsassa), buffer, size, marshal);
#endif  // ALG_RSASSA
#if ALG_RSAES
        case TPM_ALG_RSAES:
            return TPMS_ENC_SCHEME_RSAES_MarshalUnmarshal(
                &(target->rsaes), buffer, size, marshal);
#endif  // ALG_RSAES
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            return TPMS_SIG_SCHEME_RSAPSS_MarshalUnmarshal(
                &(target->rsapss), buffer, size, marshal);
#endif  // ALG_RSAPSS
#if ALG_OAEP
        case TPM_ALG_OAEP:
            return TPMS_ENC_SCHEME_OAEP_MarshalUnmarshal(
                &(target->oaep), buffer, size, marshal);
#endif  // ALG_OAEP
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_RSA_SCHEME)

// Table "Definition of TPMU_ECC_SCHEME Union" (Part 2: Structures)
TPM_RC
TPMU_ECC_SCHEME_MarshalUnmarshal(TPMU_ECC_SCHEME* target,
                                 BYTE**           buffer,
                                 INT32*           size,
                                 BOOL             marshal,
                                 TPM_ALG_ID       selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&				// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }						// libtpms added end

    switch(selector)
    {
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            return TPMS_SIG_SCHEME_ECDSA_MarshalUnmarshal(
                &(target->ecdsa), buffer, size, marshal);
#endif  // ALG_ECDSA
#if ALG_ECDH
        case TPM_ALG_ECDH:
            return TPMS_KEY_SCHEME_ECDH_MarshalUnmarshal(
                &(target->ecdh), buffer, size, marshal);
#endif  // ALG_ECDH
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            return TPMS_SIG_SCHEME_ECDAA_MarshalUnmarshal(
                &(target->ecdaa), buffer, size, marshal);
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            return TPMS_KEY_SCHEME_SM2_MarshalUnmarshal(
                &(target->sm2), buffer, size, marshal);
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            return TPMS_SIG_SCHEME_ECSCHNORR_MarshalUnmarshal(
                &(target->ecschnorr), buffer, size, marshal);
#endif  // ALG_ECSCHNORR
#if ALG_ECMQV
        case TPM_ALG_ECMQV:
            return TPMS_KEY_SCHEME_ECMQV_MarshalUnmarshal(
                &(target->ecmqv), buffer, size, marshal);
#endif  // ALG_ECMQV
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_ECC_SCHEME)

const TPM_ALG_ID TPMI_ALG_RSA_SCHEME_VALUES[] = {
#if ALG_RSASSA
    TPM_ALG_RSASSA,
#endif  // ALG_RSASSA
#if ALG_RSAES
    TPM_ALG_RSAES,
#endif  // ALG_RSAES
#if ALG_RSAPSS
    TPM_ALG_RSAPSS,
#endif  // ALG_RSAPSS
#if ALG_OAEP
    TPM_ALG_OAEP,
#endif  // ALG_OAEP
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_RSA_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_RSA_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_RSA_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_RSA_SCHEME_VALUES),
                                       TPM_RC_VALUE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_VALUE;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_RSA_SCHEME_MarshalUnmarshal(
    TPMI_ALG_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_RSA_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_RSA_SCHEME_VALUES) - 1,
                                       TPM_RC_VALUE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                          *target)) {
            result = TPM_RC_VALUE;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_RSA_SCHEME,)

// Table "Definition of TPMT_RSA_SCHEME Structure" (Part 2: Structures)
TPM_RC
TPMT_RSA_SCHEME_Plus_MarshalUnmarshal(
    TPMT_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_RSA_SCHEME_Plus_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_RSA_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_RSA_SCHEME_MarshalUnmarshal(
    TPMT_RSA_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_RSA_SCHEME_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_RSA_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}

const TPM_ALG_ID TPMI_ALG_RSA_DECRYPT_VALUES[] = {
#if ALG_RSAES
    TPM_ALG_RSAES,
#endif  // ALG_RSAES
#if ALG_OAEP
    TPM_ALG_OAEP,
#endif  // ALG_OAEP
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_RSA_DECRYPT Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_RSA_DECRYPT_Plus_MarshalUnmarshal(
    TPMI_ALG_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_RSA_DECRYPT_VALUES,
                                       ARRAYSIZE(TPMI_ALG_RSA_DECRYPT_VALUES),
                                       TPM_RC_VALUE);
}
TPM_RC
TPMI_ALG_RSA_DECRYPT_MarshalUnmarshal(
    TPMI_ALG_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_RSA_DECRYPT_VALUES,
                                       ARRAYSIZE(TPMI_ALG_RSA_DECRYPT_VALUES) - 1,
                                       TPM_RC_VALUE);
}

// Table "Definition of TPMT_RSA_DECRYPT Structure" (Part 2: Structures)
TPM_RC
TPMT_RSA_DECRYPT_Plus_MarshalUnmarshal(
    TPMT_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_RSA_DECRYPT_Plus_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_RSA_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_RSA_DECRYPT_MarshalUnmarshal(
    TPMT_RSA_DECRYPT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_RSA_DECRYPT_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_RSA_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_PUBLIC_KEY_RSA Structure" (Part 2: Structures)
TPM_RC TPM2B_PUBLIC_KEY_RSA_MarshalUnmarshal(
    TPM2B_PUBLIC_KEY_RSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_RSA_KEY_BYTES <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_RSA_KEY_BYTES);
}

// Table "Definition of TPMI_RSA_KEY_BITS Type" (Part 2: Structures)
TPM_RC
TPMI_RSA_KEY_BITS_MarshalUnmarshal(
    TPMI_RSA_KEY_BITS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added

    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(target, buffer, size, marshal));
    switch(*target)
    {
#if RSA_1024
        case 1024:
#endif  // RSA_1024
#if RSA_2048
        case 2048:
#endif  // RSA_2048
#if RSA_3072
        case 3072:
#endif  // RSA_3072
#if RSA_4096
        case 4096:
#endif  // RSA_4096
#if RSA_16384
        case 16384:
#endif  // RSA_16384
            break;
        default:
            return TPM_RC_VALUE;
    }
					// libtpms added begin
    if (!marshal &&
        !RuntimeAlgorithmKeySizeCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm,
                                             TPM_ALG_RSA,
                                             *target,
                                             g_RuntimeProfile.stateFormatLevel)) {
       *target = orig_target;
       return TPM_RC_VALUE;
    }					// libtpms added end

    return TPM_RC_SUCCESS;
}
UNMARSHAL(TPMI_RSA_KEY_BITS)

// Table "Definition of TPM2B_ECC_PARAMETER Structure" (Part 2: Structures)
TPM_RC TPM2B_ECC_PARAMETER_MarshalUnmarshal(
    TPM2B_ECC_PARAMETER* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(MAX_ECC_KEY_BYTES <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, MAX_ECC_KEY_BYTES);
}

// Table "Definition of TPMS_ECC_POINT Structure" (Part 2: Structures)
TPM_RC
TPMS_ECC_POINT_MarshalUnmarshal(
    TPMS_ECC_POINT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->x), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->y), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_ECC_POINT Structure" (Part 2: Structures)
TPM_RC
TPM2B_ECC_POINT_MarshalUnmarshal(
    TPM2B_ECC_POINT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(
        TPMS_ECC_POINT_MarshalUnmarshal(&(target->point), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

const TPM_ALG_ID TPMI_ALG_ECC_SCHEME_VALUES[] = {
#if ALG_ECDSA
    TPM_ALG_ECDSA,
#endif  // ALG_ECDSA
#if ALG_ECDH
    TPM_ALG_ECDH,
#endif  // ALG_ECDH
#if ALG_ECDAA
    TPM_ALG_ECDAA,
#endif  // ALG_ECDAA
#if ALG_SM2
    TPM_ALG_SM2,
#endif  // ALG_SM2
#if ALG_ECSCHNORR
    TPM_ALG_ECSCHNORR,
#endif  // ALG_ECSCHNORR
#if ALG_ECMQV
    TPM_ALG_ECMQV,
#endif  // ALG_ECMQV
#if ALG_EDDSA
    TPM_ALG_EDDSA,
#endif  // ALG_EDDSA
#if ALG_EDDSA_PH
    TPM_ALG_HASH_EDDSA,
#endif  // ALG_EDDSA_PH
    // By convention, TPM_ALG_NULL is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ALG_NULL,
};

// Table "Definition of TPMI_ALG_ECC_SCHEME Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_ECC_SCHEME_Plus_MarshalUnmarshal(
    TPMI_ALG_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_ECC_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_ECC_SCHEME_VALUES),
                                       TPM_RC_SCHEME);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, *target)) {
            result = TPM_RC_SCHEME;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ALG_ECC_SCHEME_MarshalUnmarshal(
    TPMI_ALG_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_ECC_SCHEME_VALUES,
                                       ARRAYSIZE(TPMI_ALG_ECC_SCHEME_VALUES) - 1,
                                       TPM_RC_SCHEME);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (!RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, *target)) {
            result = TPM_RC_SCHEME;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ALG_ECC_SCHEME,)

const TPM_ECC_CURVE TPMI_ECC_CURVE_VALUES[] = {
#if ECC_NIST_P192
    TPM_ECC_NIST_P192,
#endif  // ECC_NIST_P192
#if ECC_NIST_P224
    TPM_ECC_NIST_P224,
#endif  // ECC_NIST_P224
#if ECC_NIST_P256
    TPM_ECC_NIST_P256,
#endif  // ECC_NIST_P256
#if ECC_NIST_P384
    TPM_ECC_NIST_P384,
#endif  // ECC_NIST_P384
#if ECC_NIST_P521
    TPM_ECC_NIST_P521,
#endif  // ECC_NIST_P521
#if ECC_BN_P256
    TPM_ECC_BN_P256,
#endif  // ECC_BN_P256
#if ECC_BN_P638
    TPM_ECC_BN_P638,
#endif  // ECC_BN_P638
#if ECC_SM2_P256
    TPM_ECC_SM2_P256,
#endif  // ECC_SM2_P256
#if ECC_BP_P256_R1
    TPM_ECC_BP_P256_R1,
#endif  // ECC_BP_P256_R1
#if ECC_BP_P384_R1
    TPM_ECC_BP_P384_R1,
#endif  // ECC_BP_P384_R1
#if ECC_BP_P512_R1
    TPM_ECC_BP_P512_R1,
#endif  // ECC_BP_P512_R1
#if ECC_CURVE_25519
    TPM_ECC_CURVE_25519,
#endif  // ECC_CURVE_25519
#if ECC_CURVE_448
    TPM_ECC_CURVE_448,
#endif  // ECC_CURVE_448
    // By convention, TPM_ECC_NONE is the last one, so we can just decrement the
    // size of the value list when flag is FALSE.
    TPM_ECC_NONE,
};

// Table "Definition of TPMI_ECC_CURVE Type" (Part 2: Structures)
TPM_RC
TPMI_ECC_CURVE_Plus_MarshalUnmarshal(
    TPMI_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ECC_CURVE_VALUES,
                                       ARRAYSIZE(TPMI_ECC_CURVE_VALUES),
                                       TPM_RC_CURVE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (*target != TPM_ECC_NONE &&
            !CryptEccIsCurveRuntimeUsable(*target)) {
            result = TPM_RC_CURVE;
        } else if (!RuntimeAlgorithmEccKeySizeCheckEnabled(
                                &g_RuntimeProfile.RuntimeAlgorithm,
                                TPM_ALG_ECC,
                                CryptoEcc_GetKeySizeForCurve(*target),
                                *target,
                                g_RuntimeProfile.stateFormatLevel)) {
            result = TPM_RC_CURVE;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
TPM_RC
TPMI_ECC_CURVE_MarshalUnmarshal(
    TPMI_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    STORE_TARGET(target);			// libtpms added
    TPM_RC result;				// libtpms added

    result = TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ECC_CURVE_VALUES,
                                       ARRAYSIZE(TPMI_ECC_CURVE_VALUES) - 1,
                                       TPM_RC_CURVE);
    if (!marshal && result == TPM_RC_SUCCESS)	// libtpms added begin
    {
        if (*target != TPM_ECC_NONE &&
            !CryptEccIsCurveRuntimeUsable(*target)) {
            result = TPM_RC_CURVE;
        } else if (!RuntimeAlgorithmEccKeySizeCheckEnabled(
                                &g_RuntimeProfile.RuntimeAlgorithm,
                                TPM_ALG_ECC,
                                CryptoEcc_GetKeySizeForCurve(*target),
                                *target,
                                g_RuntimeProfile.stateFormatLevel)) {
            result = TPM_RC_CURVE;
        }
        RESTORE_TARGET(result, target);
    }
    return result;				// libtpms added end
}
FLAGGED_UNMARSHAL(TPMI_ECC_CURVE,)

// Table "Definition of TPMT_ECC_SCHEME Structure" (Part 2: Structures)
TPM_RC
TPMT_ECC_SCHEME_Plus_MarshalUnmarshal(
    TPMT_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_ECC_SCHEME_Plus_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_ECC_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_ECC_SCHEME_MarshalUnmarshal(
    TPMT_ECC_SCHEME* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_ECC_SCHEME_MarshalUnmarshal(
        &(target->scheme), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_ECC_SCHEME_MarshalUnmarshal(
        &(target->details), buffer, size, marshal, (UINT32)target->scheme));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_ALGORITHM_DETAIL_ECC Structure" (Part 2: Structures)
TPM_RC TPMS_ALGORITHM_DETAIL_ECC_MarshalUnmarshal(
    TPMS_ALGORITHM_DETAIL_ECC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM_ECC_CURVE_MarshalUnmarshal(&(target->curveID), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->keySize), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMT_KDF_SCHEME_FlaggedMarshalUnmarshal(
        &(target->kdf), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(TPMT_ECC_SCHEME_FlaggedMarshalUnmarshal(
        &(target->sign), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->p), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->a), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->b), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->gX), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->gY), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->n), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_ECC_PARAMETER_MarshalUnmarshal(&(target->h), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_SIGNATURE_RSA Structure" (Part 2: Structures)
TPM_RC
TPMS_SIGNATURE_RSA_MarshalUnmarshal(
    TPMS_SIGNATURE_RSA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->hash), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_PUBLIC_KEY_RSA_MarshalUnmarshal(&(target->sig), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_SIGNATURE_ECC Structure" (Part 2: Structures)
TPM_RC
TPMS_SIGNATURE_ECC_MarshalUnmarshal(
    TPMS_SIGNATURE_ECC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->hash), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(TPM2B_ECC_PARAMETER_MarshalUnmarshal(
        &(target->signatureR), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_ECC_PARAMETER_MarshalUnmarshal(
        &(target->signatureS), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_SIGNATURE Union" (Part 2: Structures)
TPM_RC
TPMU_SIGNATURE_MarshalUnmarshal(TPMU_SIGNATURE* target,
                                BYTE**          buffer,
                                INT32*          size,
                                BOOL            marshal,
                                TPM_ALG_ID      selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if (!marshal &&				// libtpms added begin
        !RuntimeAlgorithmCheckEnabled(&g_RuntimeProfile.RuntimeAlgorithm, selector)) {
        return TPM_RC_SELECTOR;
    }						// libtpms added end

    switch(selector)
    {
#if ALG_HMAC
        case TPM_ALG_HMAC:
            return TPMT_HA_FlaggedMarshalUnmarshal(
                &(target->hmac), buffer, size, marshal, FALSE);
#endif  // ALG_HMAC
#if ALG_RSASSA
        case TPM_ALG_RSASSA:
            return TPMS_SIGNATURE_RSASSA_MarshalUnmarshal(
                &(target->rsassa), buffer, size, marshal);
#endif  // ALG_RSASSA
#if ALG_RSAPSS
        case TPM_ALG_RSAPSS:
            return TPMS_SIGNATURE_RSAPSS_MarshalUnmarshal(
                &(target->rsapss), buffer, size, marshal);
#endif  // ALG_RSAPSS
#if ALG_ECDSA
        case TPM_ALG_ECDSA:
            return TPMS_SIGNATURE_ECDSA_MarshalUnmarshal(
                &(target->ecdsa), buffer, size, marshal);
#endif  // ALG_ECDSA
#if ALG_ECDAA
        case TPM_ALG_ECDAA:
            return TPMS_SIGNATURE_ECDAA_MarshalUnmarshal(
                &(target->ecdaa), buffer, size, marshal);
#endif  // ALG_ECDAA
#if ALG_SM2
        case TPM_ALG_SM2:
            return TPMS_SIGNATURE_SM2_MarshalUnmarshal(
                &(target->sm2), buffer, size, marshal);
#endif  // ALG_SM2
#if ALG_ECSCHNORR
        case TPM_ALG_ECSCHNORR:
            return TPMS_SIGNATURE_ECSCHNORR_MarshalUnmarshal(
                &(target->ecschnorr), buffer, size, marshal);
#endif  // ALG_ECSCHNORR
#if ALG_EDDSA
        case TPM_ALG_EDDSA:
            return TPMS_SIGNATURE_EDDSA_MarshalUnmarshal(
                &(target->eddsa), buffer, size, marshal);
#endif  // ALG_EDDSA
#if ALG_EDDSA_PH
        case TPM_ALG_HASH_EDDSA:
            return TPMS_SIGNATURE_EDDSA_PH_MarshalUnmarshal(
                &(target->hash_eddsa), buffer, size, marshal);
#endif  // ALG_EDDSA_PH
#if ALG_LMS
        case TPM_ALG_LMS:
            return TPMS_SIGNATURE_LMS_MarshalUnmarshal(
                &(target->lms), buffer, size, marshal);
#endif  // ALG_LMS
#if ALG_XMSS
        case TPM_ALG_XMSS:
            return TPMS_SIGNATURE_XMSS_MarshalUnmarshal(
                &(target->xmss), buffer, size, marshal);
#endif  // ALG_XMSS
        case TPM_ALG_NULL:
            return TPM_RC_SUCCESS;
    }

    return TPM_RC_SELECTOR;
}
UNION_UNMARSHAL(TPMU_SIGNATURE)

// Table "Definition of TPMT_SIGNATURE Structure" (Part 2: Structures)
TPM_RC
TPMT_SIGNATURE_Plus_MarshalUnmarshal(
    TPMT_SIGNATURE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SIG_SCHEME_Plus_MarshalUnmarshal(
        &(target->sigAlg), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SIGNATURE_MarshalUnmarshal(
        &(target->signature), buffer, size, marshal, (UINT32)target->sigAlg));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_SIGNATURE_MarshalUnmarshal(
    TPMT_SIGNATURE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_SIG_SCHEME_MarshalUnmarshal(
        &(target->sigAlg), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SIGNATURE_MarshalUnmarshal(
        &(target->signature), buffer, size, marshal, (UINT32)target->sigAlg));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_ENCRYPTED_SECRET Union" (Part 2: Structures)
TPM_RC
TPMU_ENCRYPTED_SECRET_MarshalUnmarshal(TPMU_ENCRYPTED_SECRET* target,
                                       BYTE**                 buffer,
                                       INT32*                 size,
                                       BOOL                   marshal,
                                       TPM_ALG_ID             selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
#if ALG_ECC
        case TPM_ALG_ECC:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->ecc),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)sizeof(TPMS_ECC_POINT));
#endif  // ALG_ECC
#if ALG_RSA
        case TPM_ALG_RSA:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->rsa),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)MAX_RSA_KEY_BYTES);
#endif  // ALG_RSA
#if ALG_SYMCIPHER
        case TPM_ALG_SYMCIPHER:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->symmetric),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)sizeof(TPM2B_DIGEST));
#endif  // ALG_SYMCIPHER
#if ALG_KEYEDHASH
        case TPM_ALG_KEYEDHASH:
            return BYTE_Array_MarshalUnmarshal((BYTE*)&(target->keyedHash),
                                               buffer,
                                               size,
                                               marshal,
                                               (INT32)sizeof(TPM2B_DIGEST));
#endif  // ALG_KEYEDHASH
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPM2B_ENCRYPTED_SECRET Structure" (Part 2: Structures)
TPM_RC TPM2B_ENCRYPTED_SECRET_MarshalUnmarshal(
    TPM2B_ENCRYPTED_SECRET* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMU_ENCRYPTED_SECRET) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMU_ENCRYPTED_SECRET));
}

const TPM_ALG_ID TPMI_ALG_PUBLIC_VALUES[] = {
#if ALG_RSA
    TPM_ALG_RSA,
#endif  // ALG_RSA
#if ALG_KEYEDHASH
    TPM_ALG_KEYEDHASH,
#endif  // ALG_KEYEDHASH
#if ALG_ECC
    TPM_ALG_ECC,
#endif  // ALG_ECC
#if ALG_SYMCIPHER
    TPM_ALG_SYMCIPHER,
#endif  // ALG_SYMCIPHER
};

// Table "Definition of TPMI_ALG_PUBLIC Type" (Part 2: Structures)
TPM_RC
TPMI_ALG_PUBLIC_MarshalUnmarshal(
    TPMI_ALG_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    return TPM_ALG_ID_MarshalUnmarshal(target,
                                       buffer,
                                       size,
                                       marshal,
                                       TPMI_ALG_PUBLIC_VALUES,
                                       ARRAYSIZE(TPMI_ALG_PUBLIC_VALUES),
                                       TPM_RC_TYPE);
}

// Table "Definition of TPMU_PUBLIC_ID Union" (Part 2: Structures)
TPM_RC
TPMU_PUBLIC_ID_MarshalUnmarshal(TPMU_PUBLIC_ID* target,
                                BYTE**          buffer,
                                INT32*          size,
                                BOOL            marshal,
                                TPM_ALG_ID      selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
#if ALG_KEYEDHASH
        case TPM_ALG_KEYEDHASH:
            return TPM2B_DIGEST_MarshalUnmarshal(
                &(target->keyedHash), buffer, size, marshal);
#endif  // ALG_KEYEDHASH
#if ALG_SYMCIPHER
        case TPM_ALG_SYMCIPHER:
            return TPM2B_DIGEST_MarshalUnmarshal(
                &(target->sym), buffer, size, marshal);
#endif  // ALG_SYMCIPHER
#if ALG_RSA
        case TPM_ALG_RSA:
            return TPM2B_PUBLIC_KEY_RSA_MarshalUnmarshal(
                &(target->rsa), buffer, size, marshal);
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            return TPMS_ECC_POINT_MarshalUnmarshal(
                &(target->ecc), buffer, size, marshal);
#endif  // ALG_ECC
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMS_KEYEDHASH_PARMS Structure" (Part 2: Structures)
TPM_RC
TPMS_KEYEDHASH_PARMS_MarshalUnmarshal(
    TPMS_KEYEDHASH_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMT_KEYEDHASH_SCHEME_FlaggedMarshalUnmarshal(
        &(target->scheme), buffer, size, marshal, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_RSA_PARMS Structure" (Part 2: Structures)
TPM_RC
TPMS_RSA_PARMS_MarshalUnmarshal(
    TPMS_RSA_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMT_SYM_DEF_OBJECT_FlaggedMarshalUnmarshal(
        &(target->symmetric), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(TPMT_RSA_SCHEME_FlaggedMarshalUnmarshal(
        &(target->scheme), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(TPMI_RSA_KEY_BITS_MarshalUnmarshal(
        &(target->keyBits), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->exponent), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_ECC_PARMS Structure" (Part 2: Structures)
TPM_RC
TPMS_ECC_PARMS_MarshalUnmarshal(
    TPMS_ECC_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMT_SYM_DEF_OBJECT_FlaggedMarshalUnmarshal(
        &(target->symmetric), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(TPMT_ECC_SCHEME_FlaggedMarshalUnmarshal(
        &(target->scheme), buffer, size, marshal, TRUE));
    RETURN_IF_NOT_SUCCESS(TPMI_ECC_CURVE_FlaggedMarshalUnmarshal(
        &(target->curveID), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(TPMT_KDF_SCHEME_FlaggedMarshalUnmarshal(
        &(target->kdf), buffer, size, marshal, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_PUBLIC_PARMS Union" (Part 2: Structures)
TPM_RC
TPMU_PUBLIC_PARMS_MarshalUnmarshal(TPMU_PUBLIC_PARMS* target,
                                   BYTE**             buffer,
                                   INT32*             size,
                                   BOOL               marshal,
                                   TPM_ALG_ID         selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
#if ALG_KEYEDHASH
        case TPM_ALG_KEYEDHASH:
            return TPMS_KEYEDHASH_PARMS_MarshalUnmarshal(
                &(target->keyedHashDetail), buffer, size, marshal);
#endif  // ALG_KEYEDHASH
#if ALG_SYMCIPHER
        case TPM_ALG_SYMCIPHER:
            return TPMS_SYMCIPHER_PARMS_MarshalUnmarshal(
                &(target->symDetail), buffer, size, marshal);
#endif  // ALG_SYMCIPHER
#if ALG_RSA
        case TPM_ALG_RSA:
            return TPMS_RSA_PARMS_MarshalUnmarshal(
                &(target->rsaDetail), buffer, size, marshal);
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            return TPMS_ECC_PARMS_MarshalUnmarshal(
                &(target->eccDetail), buffer, size, marshal);
#endif  // ALG_ECC
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMT_PUBLIC_PARMS Structure" (Part 2: Structures)
TPM_RC
TPMT_PUBLIC_PARMS_MarshalUnmarshal(
    TPMT_PUBLIC_PARMS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_PUBLIC_MarshalUnmarshal(&(target->type), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_PUBLIC_PARMS_MarshalUnmarshal(
        &(target->parameters), buffer, size, marshal, target->type));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMT_PUBLIC Structure" (Part 2: Structures)
TPM_RC
TPMT_PUBLIC_Plus_MarshalUnmarshal(
    TPMT_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_PUBLIC_MarshalUnmarshal(&(target->type), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_Plus_MarshalUnmarshal(
        &(target->nameAlg), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMA_OBJECT_MarshalUnmarshal(
        &(target->objectAttributes), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->authPolicy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_PUBLIC_PARMS_MarshalUnmarshal(
        &(target->parameters), buffer, size, marshal, target->type));
    RETURN_IF_NOT_SUCCESS(TPMU_PUBLIC_ID_MarshalUnmarshal(
        &(target->unique), buffer, size, marshal, target->type));

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_PUBLIC_MarshalUnmarshal(
    TPMT_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_PUBLIC_MarshalUnmarshal(&(target->type), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPMI_ALG_HASH_MarshalUnmarshal(&(target->nameAlg), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMA_OBJECT_MarshalUnmarshal(
        &(target->objectAttributes), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->authPolicy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_PUBLIC_PARMS_MarshalUnmarshal(
        &(target->parameters), buffer, size, marshal, target->type));
    RETURN_IF_NOT_SUCCESS(TPMU_PUBLIC_ID_MarshalUnmarshal(
        &(target->unique), buffer, size, marshal, target->type));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_PUBLIC Structure" (Part 2: Structures)
TPM_RC
TPM2B_PUBLIC_Plus_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(TPMT_PUBLIC_Plus_MarshalUnmarshal(
        &(target->publicArea), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}
TPM_RC
TPM2B_PUBLIC_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(
        TPMT_PUBLIC_MarshalUnmarshal(&(target->publicArea), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_TEMPLATE Structure" (Part 2: Structures)
TPM_RC TPM2B_TEMPLATE_MarshalUnmarshal(
    TPM2B_TEMPLATE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMT_PUBLIC) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMT_PUBLIC));
}

// Table "Definition of TPMU_SENSITIVE_COMPOSITE Union" (Part 2: Structures)
TPM_RC
TPMU_SENSITIVE_COMPOSITE_MarshalUnmarshal(TPMU_SENSITIVE_COMPOSITE* target,
                                          BYTE**                    buffer,
                                          INT32*                    size,
                                          BOOL                      marshal,
                                          TPM_ALG_ID                selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
#if ALG_RSA
        case TPM_ALG_RSA:
            return TPM2B_PRIVATE_KEY_RSA_MarshalUnmarshal(
                &(target->rsa), buffer, size, marshal);
#endif  // ALG_RSA
#if ALG_ECC
        case TPM_ALG_ECC:
            return TPM2B_ECC_PARAMETER_MarshalUnmarshal(
                &(target->ecc), buffer, size, marshal);
#endif  // ALG_ECC
#if ALG_KEYEDHASH
        case TPM_ALG_KEYEDHASH:
            return TPM2B_SENSITIVE_DATA_MarshalUnmarshal(
                &(target->bits), buffer, size, marshal);
#endif  // ALG_KEYEDHASH
#if ALG_SYMCIPHER
        case TPM_ALG_SYMCIPHER:
            return TPM2B_SYM_KEY_MarshalUnmarshal(
                &(target->sym), buffer, size, marshal);
#endif  // ALG_SYMCIPHER
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMT_SENSITIVE Structure" (Part 2: Structures)
TPM_RC
TPMT_SENSITIVE_MarshalUnmarshal(
    TPMT_SENSITIVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_ALG_PUBLIC_MarshalUnmarshal(
        &(target->sensitiveType), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_AUTH_MarshalUnmarshal(&(target->authValue), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->seedValue), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_SENSITIVE_COMPOSITE_MarshalUnmarshal(
        &(target->sensitive), buffer, size, marshal, target->sensitiveType));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_SENSITIVE Structure" (Part 2: Structures)
TPM_RC
TPM2B_SENSITIVE_MarshalUnmarshal(
    TPM2B_SENSITIVE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, skip unmarshalling contents if size is 0.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SUCCESS;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(TPMT_SENSITIVE_MarshalUnmarshal(
        &(target->sensitiveArea), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_PRIVATE Structure" (Part 2: Structures)
TPM_RC TPM2B_PRIVATE_MarshalUnmarshal(
    TPM2B_PRIVATE* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(_PRIVATE) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(_PRIVATE));
}

// Table "Definition of TPM2B_ID_OBJECT Structure" (Part 2: Structures)
TPM_RC TPM2B_ID_OBJECT_MarshalUnmarshal(
    TPM2B_ID_OBJECT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    TPM_STATIC_ASSERT(sizeof(TPMS_ID_OBJECT) <= TPM2B_SIZE_MAX);
    return TPM2B_MarshalUnmarshal(
        &target->b, buffer, size, marshal, sizeof(TPMS_ID_OBJECT));
}

// Table "Definition of TPMS_NV_PIN_COUNTER_PARAMETERS Structure" (Part 2: Structures)
TPM_RC
TPMS_NV_PIN_COUNTER_PARAMETERS_MarshalUnmarshal(
    TPMS_NV_PIN_COUNTER_PARAMETERS* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->pinCount), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT32_MarshalUnmarshal(&(target->pinLimit), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_NV Bits" (Part 2: Structures)
TPM_RC
TPMA_NV_MarshalUnmarshal(TPMA_NV* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT32_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*((UINT32*)target) & (UINT32)0x01f00300)
    {
        return TPM_RC_RESERVED_BITS;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMA_NV_EXP Bits" (Part 2: Structures)
TPM_RC
TPMA_NV_EXP_MarshalUnmarshal(
    TPMA_NV_EXP* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(UINT64_MarshalUnmarshal(target, buffer, size, marshal));
    // check that no reserved bits are set
    if(*((UINT64*)target) & (UINT64)0xfffffff801f00300)
    {
        return TPM_RC_RESERVED_BITS;
    }
    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_NV_PUBLIC Structure" (Part 2: Structures)
TPM_RC
TPMS_NV_PUBLIC_MarshalUnmarshal(
    TPMS_NV_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_RH_NV_LEGACY_INDEX_MarshalUnmarshal(
        &(target->nvIndex), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->nameAlg), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(
        TPMA_NV_MarshalUnmarshal(&(target->attributes), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->authPolicy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->dataSize), buffer, size, marshal));
    if(target->dataSize > MAX_NV_INDEX_SIZE)
    {
        return TPM_RC_SIZE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_NV_PUBLIC Structure" (Part 2: Structures)
TPM_RC
TPM2B_NV_PUBLIC_MarshalUnmarshal(
    TPM2B_NV_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(
        TPMS_NV_PUBLIC_MarshalUnmarshal(&(target->nvPublic), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_NV_PUBLIC_EXP_ATTR Structure" (Part 2: Structures)
TPM_RC
TPMS_NV_PUBLIC_EXP_ATTR_MarshalUnmarshal(
    TPMS_NV_PUBLIC_EXP_ATTR* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(TPMI_RH_NV_EXP_INDEX_MarshalUnmarshal(
        &(target->nvIndex), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMI_ALG_HASH_FlaggedMarshalUnmarshal(
        &(target->nameAlg), buffer, size, marshal, FALSE));
    RETURN_IF_NOT_SUCCESS(
        TPMA_NV_EXP_MarshalUnmarshal(&(target->attributes), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->authPolicy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->dataSize), buffer, size, marshal));
    if(target->dataSize > MAX_NV_INDEX_SIZE)
    {
        return TPM_RC_SIZE;
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMU_NV_PUBLIC_2 Union" (Part 2: Structures)
TPM_RC
TPMU_NV_PUBLIC_2_MarshalUnmarshal(TPMU_NV_PUBLIC_2* target,
                                  BYTE**            buffer,
                                  INT32*            size,
                                  BOOL              marshal,
                                  TPM_HT            selector)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    switch(selector)
    {
        case TPM_HT_NV_INDEX:
            return TPMS_NV_PUBLIC_MarshalUnmarshal(
                &(target->nvIndex), buffer, size, marshal);
        case TPM_HT_EXTERNAL_NV:
            return TPMS_NV_PUBLIC_EXP_ATTR_MarshalUnmarshal(
                &(target->externalNV), buffer, size, marshal);
        case TPM_HT_PERMANENT_NV:
            return TPMS_NV_PUBLIC_MarshalUnmarshal(
                &(target->permanentNV), buffer, size, marshal);
    }

    return TPM_RC_SELECTOR;
}

// Table "Definition of TPMT_NV_PUBLIC_2 Structure" (Part 2: Structures)
TPM_RC
TPMT_NV_PUBLIC_2_MarshalUnmarshal(
    TPMT_NV_PUBLIC_2* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT8_MarshalUnmarshal(&(target->handleType), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMU_NV_PUBLIC_2_MarshalUnmarshal(
        &(target->nvPublic2), buffer, size, marshal, (UINT32)target->handleType));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_NV_PUBLIC_2 Structure" (Part 2: Structures)
TPM_RC
TPM2B_NV_PUBLIC_2_MarshalUnmarshal(
    TPM2B_NV_PUBLIC_2* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    UINT16* sizeTarget = marshal ? &placeholderSize : &target->size;

    RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(sizeTarget, buffer, size, marshal));
    // In the case of unmarshalling, check that the contents aren't missing.
    if(!marshal && target->size == 0)
    {
        return TPM_RC_SIZE;
    }

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(TPMT_NV_PUBLIC_2_MarshalUnmarshal(
        &(target->nvPublic2), buffer, size, marshal));
    // In the case of unmarshalling, check that the unmarshalled size matches
    // what was given earlier.
    if(!marshal && target->size != (startSize - *size))
    {
        return TPM_RC_SIZE;
    }

    if(marshal)
    {
        // In the case of marshalling, we need to go back and marshal the
        // (now known) size at the beginning of the buffer.
        // We know that the buffer is at least 2 bytes long (because we didn't
        // bail out after marshalling the placeholder before).
        INT32 sizeForSize = 2;
        placeholderSize   = (UINT16)(startSize - *size);
        RETURN_IF_NOT_SUCCESS(UINT16_MarshalUnmarshal(
            &placeholderSize, &startBuffer, &sizeForSize, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_CONTEXT_DATA Structure" (Part 2: Structures)
TPM_RC
TPMS_CONTEXT_DATA_MarshalUnmarshal(
    TPMS_CONTEXT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->integrity), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_CONTEXT_SENSITIVE_MarshalUnmarshal(
        &(target->encrypted), buffer, size, marshal));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_CONTEXT Structure" (Part 2: Structures)
TPM_RC
TPMS_CONTEXT_MarshalUnmarshal(
    TPMS_CONTEXT* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    INT32 orig_size = *size;					// libtpms added
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    RETURN_IF_NOT_SUCCESS(
        UINT64_MarshalUnmarshal(&(target->sequence), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMI_DH_SAVED_MarshalUnmarshal(
        &(target->savedHandle), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPMI_RH_HIERARCHY_MarshalUnmarshal(
        &(target->hierarchy), buffer, size, marshal));
    RETURN_IF_NOT_SUCCESS(TPM2B_CONTEXT_DATA_MarshalUnmarshal(
        &(target->contextBlob), buffer, size, marshal));

    if (!marshal) {						// libtpms added begin
        if (*size > 0) {
            /* Windows 2019 server pads the command TPM_ContextLoad up to the value of
             * TPM_PT_MAX_OBJECT_CONTENT for the TPMS_CONTEXT part and we end up with
             * left-over padding bytes here that will make the TPM2_ContextLoad command
             * fail. This is because we don't just write an OBJECT as the context but use
             * ANY_OBJECT_Marshal to write it, which consumes less bytes. We had to do
             * this due to a Linux TPM resource manager bug that couldn't deal with the
             * larger context sizes once RSA 3072 was enabled and it ran out of memory
             * when receiving contexts.
             * Luckily only one command needs TPMS_CONTEXT unmarshalled, so we can adjust
             * for the left-over padding here but also ONLY do this if
             * 'orig_size' == value(TPM_PT_MAX_OBJECT_CONTENT).
             */
            static UINT32 tpm_pt_max_object_context;

            if (tpm_pt_max_object_context == 0) {
                TPML_TAGGED_TPM_PROPERTY tttp;

                TPMCapGetProperties(TPM_PT_MAX_OBJECT_CONTEXT, 1, &tttp);
                if (tttp.count == 1)
                    tpm_pt_max_object_context = tttp.tpmProperty[0].value;
            }
            if ((UINT32)orig_size == tpm_pt_max_object_context)
                *size = 0; /* consume the padding bytes */
        }
    }								// libtpms added end
    return TPM_RC_SUCCESS;
}

// Table "Definition of TPMS_CREATION_DATA Structure" (Part 2: Structures)
TPM_RC TPMS_CREATION_DATA_MarshalUnmarshal(
    TPMS_CREATION_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    RETURN_IF_NOT_SUCCESS(TPML_PCR_SELECTION_MarshalUnmarshal(
        &(target->pcrSelect), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DIGEST_MarshalUnmarshal(&(target->pcrDigest), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPMA_LOCALITY_MarshalUnmarshal(&(target->locality), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&(target->parentNameAlg), buffer, size, TRUE));
    // algorithm ID validation is not needed because this function does not
    // support unmarshalling.
    RETURN_IF_NOT_SUCCESS(
        TPM2B_NAME_MarshalUnmarshal(&(target->parentName), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(TPM2B_NAME_MarshalUnmarshal(
        &(target->parentQualifiedName), buffer, size, TRUE));
    RETURN_IF_NOT_SUCCESS(
        TPM2B_DATA_MarshalUnmarshal(&(target->outsideInfo), buffer, size, TRUE));

    return TPM_RC_SUCCESS;
}

// Table "Definition of TPM2B_CREATION_DATA Structure" (Part 2: Structures)
TPM_RC TPM2B_CREATION_DATA_MarshalUnmarshal(
    TPM2B_CREATION_DATA* target, BYTE** buffer, INT32* size, BOOL marshal)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    BYTE*  startBuffer     = *buffer;
    UINT16 placeholderSize = 0;

    // NOTE: Unlike many TPM2B structures (which are just a buffer), this
    // structure wraps another with a size ("size=" in Part 2 of the spec).
    // We need to save space for the size field, but in the case of marshalling,
    // we don't actually know the size yet, so we marshal a placeholder.
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&placeholderSize, buffer, size, TRUE));

    // Compute the (un)marshalled size of the field by subtracting the old value
    // of size after (un)marshalling.
    INT32 startSize = *size;
    RETURN_IF_NOT_SUCCESS(TPMS_CREATION_DATA_MarshalUnmarshal(
        &(target->creationData), buffer, size, TRUE));

    // In the case of marshalling, we need to go back and marshal the
    // (now known) size at the beginning of the buffer.
    // We know that the buffer is at least 2 bytes long (because we didn't
    // bail out after marshalling the placeholder before).
    INT32 sizeForSize = 2;
    placeholderSize   = (UINT16)(startSize - *size);
    RETURN_IF_NOT_SUCCESS(
        UINT16_MarshalUnmarshal(&placeholderSize, &startBuffer, &sizeForSize, TRUE));

    return TPM_RC_SUCCESS;
}

// For structures that unmarshals/marshals an array, the code calls an
// un/marshalling function to process the array of the defined type.
// This section contains the functions that perform that operation
// Array Unmarshal/Marshal for BYTE
TPM_RC
BYTE_Array_MarshalUnmarshal(
    BYTE* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    if(*size < count)
    {
        return TPM_RC_INSUFFICIENT;
    }
    if(marshal)
    {
        memcpy(*buffer, target, count);
    }
    else
    {
        memcpy(target, *buffer, count);
    }
    *size -= count;
    *buffer += count;

    return TPM_RC_SUCCESS;
}

// Array Unmarshal and Marshal for TPM_ALG_ID
TPM_RC
TPM_ALG_ID_Array_MarshalUnmarshal(
    TPM_ALG_ID* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            UINT16_MarshalUnmarshal(&target[i], buffer, size, marshal));
        // algorithm ID validation is not needed because the only function that
        // uses TPM_ALG_ID_Array_Unmarshal or TPML_ALG_ID_Unmarshal is
        // TPM2_IncrementalSelfTest, which validates algorithm IDs on its own.
        //
        // TODO: Perform alg ID validation here instead of wherever IncrementalSelfTest is doing it.
    }

    return TPM_RC_SUCCESS;
}

// Array Unmarshal and Marshal for TPM_CC
TPM_RC
TPM_CC_Array_MarshalUnmarshal(
    TPM_CC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPM_CC_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPM_ECC_CURVE
TPM_RC TPM_ECC_CURVE_Array_MarshalUnmarshal(
    TPM_ECC_CURVE* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPM_ECC_CURVE_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPM_HANDLE
TPM_RC TPM_HANDLE_Array_MarshalUnmarshal(
    TPM_HANDLE* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);
    // This function does not support unmarshalling, only marshalling.
    pAssert_RC(marshal);
    UNUSED_PARAMETER(marshal);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            UINT32_MarshalUnmarshal(&target[i], buffer, size, TRUE));
    }

    return TPM_RC_SUCCESS;
}

// Array Unmarshal and Marshal for TPM2B_DIGEST
TPM_RC
TPM2B_DIGEST_Array_MarshalUnmarshal(
    TPM2B_DIGEST* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPM2B_DIGEST_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Unmarshal and Marshal for TPM2B_VENDOR_PROPERTY
TPM_RC
TPM2B_VENDOR_PROPERTY_Array_MarshalUnmarshal(TPM2B_VENDOR_PROPERTY* target,
                                             BYTE**                 buffer,
                                             INT32*                 size,
                                             BOOL                   marshal,
                                             INT32                  count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(TPM2B_VENDOR_PROPERTY_MarshalUnmarshal(
            &target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMA_CC
TPM_RC TPMA_CC_Array_MarshalUnmarshal(
    TPMA_CC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMA_CC_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMS_ACT_DATA
TPM_RC TPMS_ACT_DATA_Array_MarshalUnmarshal(
    TPMS_ACT_DATA* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMS_ACT_DATA_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMS_ALG_PROPERTY
TPM_RC TPMS_ALG_PROPERTY_Array_MarshalUnmarshal(
    TPMS_ALG_PROPERTY* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMS_ALG_PROPERTY_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Unmarshal and Marshal for TPMS_PCR_SELECTION
TPM_RC
TPMS_PCR_SELECTION_Array_MarshalUnmarshal(
    TPMS_PCR_SELECTION* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMS_PCR_SELECTION_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMS_TAGGED_PCR_SELECT
TPM_RC TPMS_TAGGED_PCR_SELECT_Array_MarshalUnmarshal(TPMS_TAGGED_PCR_SELECT* target,
                                                     BYTE**                  buffer,
                                                     INT32*                  size,
                                                     BOOL                    marshal,
                                                     INT32                   count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(TPMS_TAGGED_PCR_SELECT_MarshalUnmarshal(
            &target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMS_TAGGED_POLICY
TPM_RC TPMS_TAGGED_POLICY_Array_MarshalUnmarshal(
    TPMS_TAGGED_POLICY* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMS_TAGGED_POLICY_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMS_TAGGED_PROPERTY
TPM_RC TPMS_TAGGED_PROPERTY_Array_MarshalUnmarshal(TPMS_TAGGED_PROPERTY* target,
                                                   BYTE**                buffer,
                                                   INT32*                size,
                                                   BOOL                  marshal,
                                                   INT32                 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMS_TAGGED_PROPERTY_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Unmarshal and Marshal for TPMT_HA
TPM_RC
TPMT_HA_Array_Plus_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMT_HA_Plus_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}
TPM_RC
TPMT_HA_Array_MarshalUnmarshal(
    TPMT_HA* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPMT_HA_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPM2B_PUBLIC
#if 0
TPM_RC TPM2B_PUBLIC_Array_Plus_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPM2B_PUBLIC_Plus_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}
TPM_RC TPM2B_PUBLIC_Array_MarshalUnmarshal(
    TPM2B_PUBLIC* target, BYTE** buffer, INT32* size, BOOL marshal, INT32 count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(
            TPM2B_PUBLIC_MarshalUnmarshal(&target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}

// Array Marshal for TPMS_SPDM_SESSION_INFO
TPM_RC TPMS_SPDM_SESSION_INFO_Array_MarshalUnmarshal(TPMS_SPDM_SESSION_INFO* target,
                                                     BYTE**                  buffer,
                                                     INT32*                  size,
                                                     BOOL                    marshal,
                                                     INT32                   count)
{
    pAssert_RC(target != NULL && buffer != NULL && size != NULL);

    for(INT32 i = 0; i < count; i++)
    {
        RETURN_IF_NOT_SUCCESS(TPMS_SPDM_SESSION_INFO_MarshalUnmarshal(
            &target[i], buffer, size, marshal));
    }

    return TPM_RC_SUCCESS;
}
#endif
						// libtpms added begin

MARSHAL(UINT8)
MARSHAL(UINT16)
MARSHAL(UINT32)
MARSHAL(UINT64)
UNMARSHAL(TPM_CLOCK_ADJUST)
UNMARSHAL(TPM_EO)
UNMARSHAL(TPM_SU)
UNMARSHAL(TPM_SE)
UNMARSHAL(TPM_CAP)
UNMARSHAL(TPMA_ALGORITHM)
UNMARSHAL(TPMA_OBJECT)
UNMARSHAL(TPMA_SESSION)
UNMARSHAL(TPMA_ACT)
UNMARSHAL(TPMI_YES_NO)
FLAGGED_UNMARSHAL(TPMI_DH_OBJECT,a)
UNMARSHAL(TPMI_DH_PERSISTENT)
FLAGGED_UNMARSHAL(TPMI_DH_ENTITY, )
FLAGGED_UNMARSHAL(TPMI_DH_PCR,)
FLAGGED_UNMARSHAL(TPMI_SH_AUTH_SESSION,)
UNMARSHAL(TPMI_SH_HMAC)
UNMARSHAL(TPMI_SH_POLICY)
UNMARSHAL(TPMI_DH_CONTEXT)
UNMARSHAL(TPMI_DH_SAVED)
UNMARSHAL(TPMI_RH_HIERARCHY)
FLAGGED_UNMARSHAL(TPMI_RH_ENABLES,)
UNMARSHAL(TPMI_RH_HIERARCHY_AUTH)
UNMARSHAL(TPMI_RH_HIERARCHY_POLICY)
UNMARSHAL(TPMI_RH_BASE_HIERARCHY)
UNMARSHAL(TPMI_RH_PLATFORM)
FLAGGED_UNMARSHAL(TPMI_RH_OWNER,)
FLAGGED_UNMARSHAL(TPMI_RH_ENDORSEMENT,)
UNMARSHAL(TPMI_RH_PROVISION)
UNMARSHAL(TPMI_RH_CLEAR)
UNMARSHAL(TPMI_RH_NV_AUTH)
UNMARSHAL(TPMI_RH_LOCKOUT)
UNMARSHAL(TPMI_RH_NV_INDEX)
UNMARSHAL(TPMI_RH_NV_DEFINED_INDEX)
UNMARSHAL(TPMI_RH_NV_LEGACY_INDEX)
UNMARSHAL(TPMI_RH_NV_EXP_INDEX)
MARSHAL(TPMI_RH_NV_EXP_INDEX)
UNMARSHAL(TPMI_RH_ACT)
MARSHAL(TPMI_RH_ACT)
FLAGGED_UNMARSHAL(TPMI_ALG_KDF,)
UNMARSHAL(TPMI_ST_COMMAND_TAG)
MARSHAL_FLAGGED(TPMI_ALG_CIPHER_MODE, TRUE)
UNMARSHAL(TPMS_EMPTY)
MARSHAL(TPMS_EMPTY)
FLAGGED_UNMARSHAL(TPMT_HA,)
MARSHAL_FLAGGED(TPMT_HA, TRUE)
UNMARSHAL_CLEAR(TPM2B_DIGEST, target->t.size)
MARSHAL(TPM2B_DIGEST)
UNMARSHAL_CLEAR(TPM2B_DATA, target->t.size)
MARSHAL(TPM2B_DATA)
UNMARSHAL_CLEAR(TPM2B_EVENT, target->t.size)
UNMARSHAL_CLEAR(TPM2B_MAX_BUFFER, target->t.size)
MARSHAL(TPM2B_MAX_BUFFER)
UNMARSHAL_CLEAR(TPM2B_MAX_NV_BUFFER, target->t.size)
MARSHAL(TPM2B_MAX_NV_BUFFER)
UNMARSHAL_CLEAR(TPM2B_TIMEOUT, target->t.size)
MARSHAL(TPM2B_TIMEOUT)
UNMARSHAL_CLEAR(TPM2B_IV, target->t.size)
MARSHAL(TPM2B_IV)
UNMARSHAL_CLEAR(TPM2B_VENDOR_PROPERTY, target->t.size)
MARSHAL(TPM2B_VENDOR_PROPERTY)
UNMARSHAL_CLEAR(TPM2B_NAME, target->t.size)
MARSHAL(TPM2B_NAME)
UNMARSHAL_CLEAR(TPMS_PCR_SELECT, target->sizeofSelect)
MARSHAL(TPMS_PCR_SELECT)
UNMARSHAL_CLEAR(TPMS_PCR_SELECTION, target->sizeofSelect)
MARSHAL(TPMS_PCR_SELECTION)
UNMARSHAL(TPMT_TK_CREATION)
MARSHAL(TPMT_TK_CREATION)
UNMARSHAL(TPMT_TK_VERIFIED)
MARSHAL(TPMT_TK_VERIFIED)
UNMARSHAL(TPMT_TK_AUTH)
MARSHAL(TPMT_TK_AUTH)
UNMARSHAL(TPMT_TK_HASHCHECK)
MARSHAL(TPMT_TK_HASHCHECK)
MARSHAL(TPMS_ALG_PROPERTY)
MARSHAL(TPMS_TAGGED_PROPERTY)
MARSHAL(TPMS_TAGGED_PCR_SELECT)
MARSHAL(TPMS_TAGGED_POLICY)
MARSHAL(TPMS_ACT_DATA)
UNMARSHAL_CLEAR(TPML_CC, target->count)
MARSHAL(TPML_CC);
MARSHAL(TPML_CCA);
UNMARSHAL_CLEAR(TPML_ALG, target->count);
MARSHAL(TPML_ALG)
MARSHAL(TPML_HANDLE)
UNMARSHAL_CLEAR(TPML_DIGEST, target->count)
MARSHAL(TPML_DIGEST)
UNMARSHAL_CLEAR(TPML_DIGEST_VALUES, target->count)
MARSHAL(TPML_DIGEST_VALUES)
UNMARSHAL_CLEAR(TPML_PCR_SELECTION, target->count)
MARSHAL(TPML_PCR_SELECTION)
MARSHAL(TPML_ALG_PROPERTY);
MARSHAL(TPML_TAGGED_TPM_PROPERTY);
MARSHAL(TPML_TAGGED_PCR_PROPERTY)
MARSHAL(TPML_ECC_CURVE)
MARSHAL(TPML_TAGGED_POLICY)
MARSHAL(TPML_ACT_DATA)
UNION_MARSHAL(TPMU_CAPABILITIES)
MARSHAL(TPMS_CAPABILITY_DATA)
UNION_UNMARSHAL(TPMU_SET_CAPABILITIES)
UNMARSHAL_CLEAR(TPM2B_SET_CAPABILITY_DATA, target->size)
UNMARSHAL(TPMS_CLOCK_INFO)
MARSHAL(TPMS_CLOCK_INFO)
MARSHAL(TPMS_TIME_INFO)
MARSHAL(TPMS_TIME_ATTEST_INFO)
MARSHAL(TPMS_CERTIFY_INFO)
MARSHAL(TPMS_QUOTE_INFO)
MARSHAL(TPMS_COMMAND_AUDIT_INFO)
MARSHAL(TPMS_SESSION_AUDIT_INFO)
MARSHAL(TPMS_CREATION_INFO)
MARSHAL(TPMS_NV_CERTIFY_INFO)
MARSHAL(TPMS_NV_DIGEST_CERTIFY_INFO)
UNION_MARSHAL(TPMU_ATTEST)
MARSHAL(TPMS_ATTEST)
MARSHAL(TPM2B_ATTEST)
UNMARSHAL(TPMS_AUTH_COMMAND)
UNION_MARSHAL(TPMU_SYM_KEY_BITS)
UNION_MARSHAL(TPMU_SYM_MODE)
FLAGGED_UNMARSHAL(TPMT_SYM_DEF,)
FLAGGED_UNMARSHAL(TPMT_SYM_DEF_OBJECT,)
MARSHAL_FLAGGED(TPMT_SYM_DEF_OBJECT,TRUE)
UNMARSHAL(TPMS_SYMCIPHER_PARMS)
MARSHAL(TPMS_SYMCIPHER_PARMS)
UNMARSHAL(TPMS_DERIVE)
UNMARSHAL_CLEAR(TPM2B_SENSITIVE_DATA, target->t.size)
MARSHAL(TPM2B_SENSITIVE_DATA)
UNMARSHAL(TPMS_SENSITIVE_CREATE)
UNMARSHAL_CLEAR(TPM2B_SENSITIVE_CREATE, target->size);
UNMARSHAL(TPMS_SCHEME_HASH)
MARSHAL(TPMS_SCHEME_HASH)
UNMARSHAL(TPMS_SCHEME_ECDAA)
MARSHAL(TPMS_SCHEME_ECDAA)
FLAGGED_UNMARSHAL(TPMI_ALG_KEYEDHASH_SCHEME,)
MARSHAL(TPMS_SCHEME_XOR)
UNION_UNMARSHAL(TPMU_SCHEME_KEYEDHASH)
UNION_MARSHAL(TPMU_SCHEME_KEYEDHASH)
FLAGGED_UNMARSHAL(TPMT_KEYEDHASH_SCHEME,)
MARSHAL_FLAGGED(TPMT_KEYEDHASH_SCHEME, TRUE)
UNION_MARSHAL(TPMU_SIG_SCHEME)
FLAGGED_UNMARSHAL(TPMT_SIG_SCHEME,)
MARSHAL_FLAGGED(TPMT_SIG_SCHEME, TRUE)
UNION_UNMARSHAL(TPMU_KDF_SCHEME)
UNION_MARSHAL(TPMU_KDF_SCHEME)
FLAGGED_UNMARSHAL(TPMT_KDF_SCHEME,)
MARSHAL_FLAGGED(TPMT_KDF_SCHEME, TRUE)
UNION_MARSHAL(TPMU_RSA_SCHEME)
UNION_MARSHAL(TPMU_ECC_SCHEME)
FLAGGED_UNMARSHAL(TPMT_RSA_SCHEME,)
MARSHAL_FLAGGED(TPMT_RSA_SCHEME, TRUE)
FLAGGED_UNMARSHAL(TPMI_ALG_RSA_DECRYPT,)
FLAGGED_UNMARSHAL(TPMT_RSA_DECRYPT,)
UNMARSHAL_CLEAR(TPM2B_PUBLIC_KEY_RSA, target->t.size)
MARSHAL(TPM2B_PUBLIC_KEY_RSA)
UNMARSHAL_CLEAR(TPM2B_ECC_PARAMETER, target->t.size)
MARSHAL(TPM2B_ECC_PARAMETER)
UNMARSHAL(TPMS_ECC_POINT)
MARSHAL(TPMS_ECC_POINT)
UNMARSHAL_CLEAR(TPM2B_ECC_POINT, target->size)
MARSHAL(TPM2B_ECC_POINT)
FLAGGED_UNMARSHAL(TPMT_ECC_SCHEME,)
MARSHAL_FLAGGED(TPMT_ECC_SCHEME,TRUE)
MARSHAL(TPMS_ALGORITHM_DETAIL_ECC)
UNMARSHAL(TPMS_SIGNATURE_RSA)
MARSHAL(TPMS_SIGNATURE_RSA)
UNMARSHAL(TPMS_SIGNATURE_ECC)
MARSHAL(TPMS_SIGNATURE_ECC)
UNION_MARSHAL(TPMU_SIGNATURE)
FLAGGED_UNMARSHAL(TPMT_SIGNATURE,)
MARSHAL_FLAGGED(TPMT_SIGNATURE, TRUE)
UNION_UNMARSHAL(TPMU_ENCRYPTED_SECRET)
UNMARSHAL_CLEAR(TPM2B_ENCRYPTED_SECRET, target->t.size)
MARSHAL(TPM2B_ENCRYPTED_SECRET)
UNMARSHAL(TPMI_ALG_PUBLIC)
UNION_UNMARSHAL(TPMU_PUBLIC_ID)
UNION_MARSHAL(TPMU_PUBLIC_ID)
UNMARSHAL(TPMS_KEYEDHASH_PARMS)
MARSHAL(TPMS_KEYEDHASH_PARMS)
UNMARSHAL(TPMS_RSA_PARMS)
MARSHAL(TPMS_RSA_PARMS)
UNMARSHAL(TPMS_ECC_PARMS)
MARSHAL(TPMS_ECC_PARMS)
UNION_UNMARSHAL(TPMU_PUBLIC_PARMS)
UNION_MARSHAL(TPMU_PUBLIC_PARMS)
UNMARSHAL(TPMT_PUBLIC_PARMS)
FLAGGED_UNMARSHAL(TPMT_PUBLIC,)
MARSHAL_FLAGGED(TPMT_PUBLIC, TRUE)
FLAGGED_UNMARSHAL_CLEAR(TPM2B_PUBLIC, target->size)
MARSHAL_FLAGGED(TPM2B_PUBLIC, TRUE)
UNMARSHAL_CLEAR(TPM2B_TEMPLATE, target->t.size)
UNION_UNMARSHAL(TPMU_SENSITIVE_COMPOSITE)
UNION_MARSHAL(TPMU_SENSITIVE_COMPOSITE)
UNMARSHAL(TPMT_SENSITIVE)
MARSHAL(TPMT_SENSITIVE)
UNMARSHAL_CLEAR(TPM2B_SENSITIVE, target->size)
UNMARSHAL_CLEAR(TPM2B_PRIVATE, target->t.size)
MARSHAL(TPM2B_PRIVATE)
UNMARSHAL_CLEAR(TPM2B_ID_OBJECT, target->t.size)
MARSHAL(TPM2B_ID_OBJECT)
UNMARSHAL(TPMA_NV)
UNMARSHAL(TPMA_NV_EXP)
UNMARSHAL(TPMS_NV_PUBLIC)
MARSHAL(TPMS_NV_PUBLIC)
UNMARSHAL_CLEAR(TPM2B_NV_PUBLIC, target->size)
MARSHAL(TPM2B_NV_PUBLIC)
UNMARSHAL(TPMS_NV_PUBLIC_EXP_ATTR)
MARSHAL(TPMS_NV_PUBLIC_EXP_ATTR)
UNION_UNMARSHAL(TPMU_NV_PUBLIC_2)
UNION_MARSHAL(TPMU_NV_PUBLIC_2)
UNMARSHAL(TPMT_NV_PUBLIC_2)
MARSHAL(TPMT_NV_PUBLIC_2)
UNMARSHAL_CLEAR(TPM2B_NV_PUBLIC_2, target->size)
MARSHAL(TPM2B_NV_PUBLIC_2)
UNMARSHAL_CLEAR(TPM2B_CONTEXT_DATA, target->t.size)
MARSHAL(TPM2B_CONTEXT_DATA)
MARSHAL(TPMS_CONTEXT)
MARSHAL(TPMS_CREATION_DATA)
MARSHAL(TPM2B_CREATION_DATA)

TPM_RC
BYTE_Array_Unmarshal(BYTE* target, BYTE** buffer, INT32* size, INT32 count)
{
    return BYTE_Array_MarshalUnmarshal(target, buffer, size, FALSE, count);
}
TPM_RC BYTE_Array_Marshal(BYTE* source, BYTE** buffer, INT32* size, INT32 count)
{
    INT32 osize = *size;
    BYTE_Array_MarshalUnmarshal(source, buffer, size, TRUE, count);
    return osize - *size;
}

TPM_RC
Array_Unmarshal(BYTE *target, UINT16 targetSize, BYTE **buffer, INT32 *size)
{
    return BYTE_Array_Unmarshal(target, buffer, size, targetSize);
}

TPM_RC Array_Marshal(BYTE *source, UINT16 sourceSize, BYTE **buffer, INT32 *size)
{
    return BYTE_Array_Marshal(source, buffer, size, sourceSize);
}

TPM_RC
TPM2B_Unmarshal(TPM2B *target, UINT16 targetSize, BYTE **buffer, INT32 *size)
{
    TPM_RC result = TPM2B_MarshalUnmarshal(target, buffer, size, FALSE, targetSize);
    if (result)
        target->size = 0;
    return result;
}

TPM_RC TPM2B_Marshal(TPM2B *source, UINT32 maxSize, BYTE **buffer, INT32 *size)
{
    INT32 o_size = *size;
    TPM2B_MarshalUnmarshal(source, buffer, size, TRUE, maxSize);
    return o_size - *size;
}
						// libtpms added end

