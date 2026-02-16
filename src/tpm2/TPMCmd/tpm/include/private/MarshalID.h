// SPDX-License-Identifier: BSD-2-Clause

#ifndef TPM_INCLUDE_PRIVATE_MARSHAL_ID_H
#define TPM_INCLUDE_PRIVATE_MARSHAL_ID_H

#include "Tpm.h"

// This file defines some useful #defines and enums for marshalling.
// It uses the "X macro" pattern (https://en.wikipedia.org/wiki/X_macro) in
// order to maintain a single authoritative listing of marshal IDs.
// See the comment at the top of CommandDispatch.inl for a deeper discussion.
// The X macro for MARSHAL_ID is "DO_MARSHAL_ID".

// MARSHAL_ID is a compact unique identifier for a type that appears in a TPM
// command input or output (i.e., a type that appears in Part 3 of the spec).

// When adding new types that appear in the command interface, add them here.

// The "_Plus" suffixed values refer to the "conditional types" in Part 2 of the
// spec. These are indicated by a "+" in the type name (e.g., "TPM2B_PUBLIC+",
// which is used by TPM2_LoadExternal). In general, these refer to values where
// the "optional" value (e.g., TPM_RH_NULL or TPM_ALG_NULL) is permitted.

// This list is alphabetized, just for convenience and tidiness.
// Note that this explicitly breaks any guarantee that the values of MARSHAL_ID
// are not stable and may change from version to version. MARSHAL_ID should not
// be referenced outside of marshalling code.
#define MARSHAL_ID_VALUES                    \
    DO_MARSHAL_ID(TPM_CAP)                   \
    DO_MARSHAL_ID(TPM_CC)                    \
    DO_MARSHAL_ID(TPM_CLOCK_ADJUST)          \
    DO_MARSHAL_ID(TPM_EO)                    \
    DO_MARSHAL_ID(TPM_SE)                    \
    DO_MARSHAL_ID(TPM_SU)                    \
    DO_MARSHAL_ID(TPM2B_ATTEST)              \
    DO_MARSHAL_ID(TPM2B_AUTH)                \
    DO_MARSHAL_ID(TPM2B_CREATION_DATA)       \
    DO_MARSHAL_ID(TPM2B_DATA)                \
    DO_MARSHAL_ID(TPM2B_DIGEST)              \
    DO_MARSHAL_ID(TPM2B_ECC_PARAMETER)       \
    DO_MARSHAL_ID(TPM2B_ECC_POINT)           \
    DO_MARSHAL_ID(TPM2B_ENCRYPTED_SECRET)    \
    DO_MARSHAL_ID(TPM2B_EVENT)               \
    DO_MARSHAL_ID(TPM2B_ID_OBJECT)           \
    DO_MARSHAL_ID(TPM2B_IV)                  \
    DO_MARSHAL_ID(TPM2B_MAX_BUFFER)          \
    DO_MARSHAL_ID(TPM2B_MAX_NV_BUFFER)       \
    DO_MARSHAL_ID(TPM2B_NAME)                \
    DO_MARSHAL_ID(TPM2B_NONCE)               \
    DO_MARSHAL_ID(TPM2B_NV_PUBLIC_2)         \
    DO_MARSHAL_ID(TPM2B_NV_PUBLIC)           \
    DO_MARSHAL_ID(TPM2B_PRIVATE)             \
    DO_MARSHAL_ID(TPM2B_PUBLIC_KEY_RSA)      \
    DO_MARSHAL_ID(TPM2B_PUBLIC)              \
    DO_MARSHAL_ID(TPM2B_PUBLIC_Plus)         \
    DO_MARSHAL_ID(TPM2B_SENSITIVE_CREATE)    \
    DO_MARSHAL_ID(TPM2B_SENSITIVE_DATA)      \
    DO_MARSHAL_ID(TPM2B_SENSITIVE)           \
    DO_MARSHAL_ID(TPM2B_SET_CAPABILITY_DATA) \
    DO_MARSHAL_ID(TPM2B_TEMPLATE)            \
    DO_MARSHAL_ID(TPM2B_TIMEOUT)             \
    DO_MARSHAL_ID(TPMA_LOCALITY)             \
    DO_MARSHAL_ID(TPMI_ALG_CIPHER_MODE_Plus) \
    DO_MARSHAL_ID(TPMI_ALG_HASH)             \
    DO_MARSHAL_ID(TPMI_ALG_HASH_Plus)        \
    DO_MARSHAL_ID(TPMI_ALG_MAC_SCHEME_Plus)  \
    DO_MARSHAL_ID(TPMI_DH_CONTEXT)           \
    DO_MARSHAL_ID(TPMI_DH_ENTITY)            \
    DO_MARSHAL_ID(TPMI_DH_ENTITY_Plus)       \
    DO_MARSHAL_ID(TPMI_DH_OBJECT)            \
    DO_MARSHAL_ID(TPMI_DH_OBJECT_Plus)       \
    DO_MARSHAL_ID(TPMI_DH_PARENT_Plus)       \
    DO_MARSHAL_ID(TPMI_DH_PCR)               \
    DO_MARSHAL_ID(TPMI_DH_PCR_Plus)          \
    DO_MARSHAL_ID(TPMI_DH_PERSISTENT)        \
    DO_MARSHAL_ID(TPMI_ECC_CURVE)            \
    DO_MARSHAL_ID(TPMI_ECC_KEY_EXCHANGE)     \
    DO_MARSHAL_ID(TPMI_RH_ACT)               \
    DO_MARSHAL_ID(TPMI_RH_BASE_HIERARCHY)    \
    DO_MARSHAL_ID(TPMI_RH_CLEAR)             \
    DO_MARSHAL_ID(TPMI_RH_ENABLES)           \
    DO_MARSHAL_ID(TPMI_RH_ENDORSEMENT)       \
    DO_MARSHAL_ID(TPMI_RH_HIERARCHY_AUTH)    \
    DO_MARSHAL_ID(TPMI_RH_HIERARCHY)         \
    DO_MARSHAL_ID(TPMI_RH_HIERARCHY_POLICY)  \
    DO_MARSHAL_ID(TPMI_RH_LOCKOUT)           \
    DO_MARSHAL_ID(TPMI_RH_NV_AUTH)           \
    DO_MARSHAL_ID(TPMI_RH_NV_DEFINED_INDEX)  \
    DO_MARSHAL_ID(TPMI_RH_NV_INDEX)          \
    DO_MARSHAL_ID(TPMI_RH_PLATFORM)          \
    DO_MARSHAL_ID(TPMI_RH_PROVISION)         \
    DO_MARSHAL_ID(TPMI_SH_AUTH_SESSION)      \
    DO_MARSHAL_ID(TPMI_SH_HMAC)              \
    DO_MARSHAL_ID(TPMI_SH_POLICY)            \
    DO_MARSHAL_ID(TPMI_YES_NO)               \
    DO_MARSHAL_ID(TPML_ALG)                  \
    DO_MARSHAL_ID(TPML_CC)                   \
    DO_MARSHAL_ID(TPML_DIGEST)               \
    DO_MARSHAL_ID(TPML_DIGEST_VALUES)        \
    DO_MARSHAL_ID(TPML_PCR_SELECTION)        \
    DO_MARSHAL_ID(TPMS_ALGORITHM_DETAIL_ECC) \
    DO_MARSHAL_ID(TPMS_CAPABILITY_DATA)      \
    DO_MARSHAL_ID(TPMS_CONTEXT)              \
    DO_MARSHAL_ID(TPMS_TIME_INFO)            \
    DO_MARSHAL_ID(TPMT_HA)                   \
    DO_MARSHAL_ID(TPMT_HA_Plus)              \
    DO_MARSHAL_ID(TPMT_KDF_SCHEME_Plus)      \
    DO_MARSHAL_ID(TPMT_PUBLIC_PARMS)         \
    DO_MARSHAL_ID(TPMT_RSA_DECRYPT_Plus)     \
    DO_MARSHAL_ID(TPMT_SIG_SCHEME_Plus)      \
    DO_MARSHAL_ID(TPMT_SIGNATURE)            \
    DO_MARSHAL_ID(TPMT_SIGNATURE_Plus)       \
    DO_MARSHAL_ID(TPMT_SYM_DEF_OBJECT_Plus)  \
    DO_MARSHAL_ID(TPMT_SYM_DEF_Plus)         \
    DO_MARSHAL_ID(TPMT_TK_AUTH)              \
    DO_MARSHAL_ID(TPMT_TK_CREATION)          \
    DO_MARSHAL_ID(TPMT_TK_HASHCHECK)         \
    DO_MARSHAL_ID(TPMT_TK_VERIFIED)          \
    DO_MARSHAL_ID(UINT16)                    \
    DO_MARSHAL_ID(UINT32)                    \
    DO_MARSHAL_ID(UINT64)

// Expand the list of IDs to the enum as e.g., {
//     MARSHAL_ID_TPM_CAP,
//     MARSHAL_ID_TPM_CC,
//     ...
// };
#define DO_MARSHAL_ID(_id_) MARSHAL_ID_##_id_,
typedef PACKED_ENUM_BEGIN _MARSHAL_ID
{
    // This is a special value for indicating separators in dispatch tables.
    MARSHAL_ID_DISPATCH_TABLE_SEPARATOR,
    MARSHAL_ID_VALUES
} MARSHAL_ID PACKED_ENUM_END;
#undef DO_MARSHAL_ID

// Generic MarshalUnmarshal handler for any type with a MARSHAL_ID.
TPM_RC MarshalUnmarshalByID(
    void* target, BYTE** buffer, INT32* size, BOOL marshal, MARSHAL_ID id);

#endif  // TPM_INCLUDE_PRIVATE_MARSHAL_ID_H
