// SPDX-License-Identifier: BSD-2-Clause

#ifndef TPM_INCLUDE_PRIVATE_DISPATCH_ID_H
#define TPM_INCLUDE_PRIVATE_DISPATCH_ID_H

#include "Tpm.h"
#include "MarshalID.h"

// This file defines some useful #defines, enums and types for command dispatch.
// It uses the "X macro" pattern (https://en.wikipedia.org/wiki/X_macro) in
// order to maintain a single authoritative listing of command IDs.
// See the comment at the top of CommandDispatch.inl for a deeper discussion.
// The X macro for DISPATCH_ID is "DO_DISPATCH_ID".

// TODO: https://github.com/TrustedComputingGroup/TPM-Internal/issues/396 -
// DISPATCH_ID was added at the same time as MARSHAL_ID. We may be able to come
// up with a way to eliminate the X macros here in the future.

// For dispatch table separators with MARSHAL_ID_DISPATCH_TABLE_SEPARATOR,
// `offset` indicates which section comes next.
// The table always implied to begin with "START_INPUT_HANDLES".
#define START_INPUT_PARAMETERS  0xFFFF
#define START_OUTPUT_HANDLES    0xFFFE
#define START_OUTPUT_PARAMETERS 0xFFFD

// DISPATCH_ID is a compact unique identifier for a command handler.
// X macro (https://en.wikipedia.org/wiki/X_macro) with the authoritative
// list of all dispatch IDs. This is used to define the enum as well as
// implement various functions.
// When adding new commands appear in Part 3, add them here.

// We wrap the DO_DISPATCH_ID macro with DO_DISPATCH_ID_CC so that it only
// expands DO_DISPATCH_ID(Foo) if CC_Foo is 1.
// We want each ID to only get expanded if the corresponding CC #def is YES (1)
// The "_1" suffix version maps to the actual DO_DISPATCH_ID macro defined at
// the call site.
#define DO_DISPATCH_ID_Internal_1(_id_) DO_DISPATCH_ID(_id_)
// The "_0" suffix is empty.
#define DO_DISPATCH_ID_Internal_0(_id_)
// DO_DISPATCH_ID_Resolve2 pastes _guard_ (which is expected to be CC_Foo and
// resolve to 1 or 0) to compose either DO_DISPATCH_ID_Internal_1 or
// DO_DISPATCH_ID_Internal_0 above.
#define DO_DISPATCH_ID_Resolve2(_id_, _guard_) DO_DISPATCH_ID_Internal_##_guard_(_id_)
// DO_DISPATCH_ID_Resolve1 resolves any token pasting on _guard_ coming from
// DO_DISPATCH_ID_CC.
#define DO_DISPATCH_ID_Resolve1(_id_, _guard_) DO_DISPATCH_ID_Resolve2(_id_, _guard_)
// DO_DISPATCH_ID_CC(Foo) expands to DO_DISPATCH_ID(Foo) if CC_Foo is YES, otherwise it is empty
#define DO_DISPATCH_ID_CC(_id_) DO_DISPATCH_ID_Resolve1(_id_, CC_##_id_)

// This list is alphabetized, just for convenience and tidiness.
// Note that this explicitly breaks any guarantee that the values of DISPATCH_ID
// are stable; they may change from version to version. DISPATCH_ID should not
// be referenced outside of dispatch code.
#define DISPATCH_ID_VALUES                        \
    DO_DISPATCH_ID_CC(ACT_SetTimeout)             \
    DO_DISPATCH_ID_CC(ActivateCredential)         \
    DO_DISPATCH_ID_CC(Certify)                    \
    DO_DISPATCH_ID_CC(CertifyCreation)            \
    DO_DISPATCH_ID_CC(CertifyX509) /* libtpms added */ \
    DO_DISPATCH_ID_CC(ChangeEPS)                  \
    DO_DISPATCH_ID_CC(ChangePPS)                  \
    DO_DISPATCH_ID_CC(Clear)                      \
    DO_DISPATCH_ID_CC(ClearControl)               \
    DO_DISPATCH_ID_CC(ClockRateAdjust)            \
    DO_DISPATCH_ID_CC(ClockSet)                   \
    DO_DISPATCH_ID_CC(Commit)                     \
    DO_DISPATCH_ID_CC(ContextLoad)                \
    DO_DISPATCH_ID_CC(ContextSave)                \
    DO_DISPATCH_ID_CC(Create)                     \
    DO_DISPATCH_ID_CC(CreateLoaded)               \
    DO_DISPATCH_ID_CC(CreatePrimary)              \
    DO_DISPATCH_ID_CC(DictionaryAttackLockReset)  \
    DO_DISPATCH_ID_CC(DictionaryAttackParameters) \
    DO_DISPATCH_ID_CC(Duplicate)                  \
    DO_DISPATCH_ID_CC(EC_Ephemeral)               \
    DO_DISPATCH_ID_CC(ECC_Decrypt)                \
    DO_DISPATCH_ID_CC(ECC_Encrypt)                \
    DO_DISPATCH_ID_CC(ECC_Parameters)             \
    DO_DISPATCH_ID_CC(ECDH_KeyGen)                \
    DO_DISPATCH_ID_CC(ECDH_ZGen)                  \
    DO_DISPATCH_ID_CC(EncryptDecrypt)             \
    DO_DISPATCH_ID_CC(EncryptDecrypt2)            \
    DO_DISPATCH_ID_CC(EventSequenceComplete)      \
    DO_DISPATCH_ID_CC(EvictControl)               \
    DO_DISPATCH_ID_CC(FieldUpgradeData)           \
    DO_DISPATCH_ID_CC(FieldUpgradeStart)          \
    DO_DISPATCH_ID_CC(FirmwareRead)               \
    DO_DISPATCH_ID_CC(FlushContext)               \
    DO_DISPATCH_ID_CC(GetCapability)              \
    DO_DISPATCH_ID_CC(GetCommandAuditDigest)      \
    DO_DISPATCH_ID_CC(GetRandom)                  \
    DO_DISPATCH_ID_CC(GetSessionAuditDigest)      \
    DO_DISPATCH_ID_CC(GetTestResult)              \
    DO_DISPATCH_ID_CC(GetTime)                    \
    DO_DISPATCH_ID_CC(Hash)                       \
    DO_DISPATCH_ID_CC(HashSequenceStart)          \
    DO_DISPATCH_ID_CC(HierarchyChangeAuth)        \
    DO_DISPATCH_ID_CC(HierarchyControl)           \
    DO_DISPATCH_ID_CC(HMAC_Start)                 \
    DO_DISPATCH_ID_CC(HMAC)                       \
    DO_DISPATCH_ID_CC(Import)                     \
    DO_DISPATCH_ID_CC(IncrementalSelfTest)        \
    DO_DISPATCH_ID_CC(Load)                       \
    DO_DISPATCH_ID_CC(LoadExternal)               \
    DO_DISPATCH_ID_CC(MAC_Start)                  \
    DO_DISPATCH_ID_CC(MAC)                        \
    DO_DISPATCH_ID_CC(MakeCredential)             \
    DO_DISPATCH_ID_CC(NV_Certify)                 \
    DO_DISPATCH_ID_CC(NV_ChangeAuth)              \
    DO_DISPATCH_ID_CC(NV_DefineSpace)             \
    DO_DISPATCH_ID_CC(NV_DefineSpace2)            \
    DO_DISPATCH_ID_CC(NV_Extend)                  \
    DO_DISPATCH_ID_CC(NV_GlobalWriteLock)         \
    DO_DISPATCH_ID_CC(NV_Increment)               \
    DO_DISPATCH_ID_CC(NV_Read)                    \
    DO_DISPATCH_ID_CC(NV_ReadLock)                \
    DO_DISPATCH_ID_CC(NV_ReadPublic)              \
    DO_DISPATCH_ID_CC(NV_ReadPublic2)             \
    DO_DISPATCH_ID_CC(NV_SetBits)                 \
    DO_DISPATCH_ID_CC(NV_UndefineSpace)           \
    DO_DISPATCH_ID_CC(NV_UndefineSpaceSpecial)    \
    DO_DISPATCH_ID_CC(NV_Write)                   \
    DO_DISPATCH_ID_CC(NV_WriteLock)               \
    DO_DISPATCH_ID_CC(ObjectChangeAuth)           \
    DO_DISPATCH_ID_CC(PCR_Allocate)               \
    DO_DISPATCH_ID_CC(PCR_Event)                  \
    DO_DISPATCH_ID_CC(PCR_Extend)                 \
    DO_DISPATCH_ID_CC(PCR_Read)                   \
    DO_DISPATCH_ID_CC(PCR_Reset)                  \
    DO_DISPATCH_ID_CC(PCR_SetAuthPolicy)          \
    DO_DISPATCH_ID_CC(PCR_SetAuthValue)           \
    DO_DISPATCH_ID_CC(PolicyAuthorize)            \
    DO_DISPATCH_ID_CC(PolicyAuthorizeNV)          \
    DO_DISPATCH_ID_CC(PolicyAuthValue)            \
    DO_DISPATCH_ID_CC(PolicyCapability)           \
    DO_DISPATCH_ID_CC(PolicyCommandCode)          \
    DO_DISPATCH_ID_CC(PolicyCounterTimer)         \
    DO_DISPATCH_ID_CC(PolicyCpHash)               \
    DO_DISPATCH_ID_CC(PolicyDuplicationSelect)    \
    DO_DISPATCH_ID_CC(PolicyGetDigest)            \
    DO_DISPATCH_ID_CC(PolicyLocality)             \
    DO_DISPATCH_ID_CC(PolicyNameHash)             \
    DO_DISPATCH_ID_CC(PolicyNV)                   \
    DO_DISPATCH_ID_CC(PolicyNvWritten)            \
    DO_DISPATCH_ID_CC(PolicyOR)                   \
    DO_DISPATCH_ID_CC(PolicyParameters)           \
    DO_DISPATCH_ID_CC(PolicyPassword)             \
    DO_DISPATCH_ID_CC(PolicyPCR)                  \
    DO_DISPATCH_ID_CC(PolicyPhysicalPresence)     \
    DO_DISPATCH_ID_CC(PolicyRestart)              \
    DO_DISPATCH_ID_CC(PolicySecret)               \
    DO_DISPATCH_ID_CC(PolicySigned)               \
    DO_DISPATCH_ID_CC(PolicyTemplate)             \
    DO_DISPATCH_ID_CC(PolicyTicket)               \
    DO_DISPATCH_ID_CC(PolicyTransportSPDM)        \
    DO_DISPATCH_ID_CC(PP_Commands)                \
    DO_DISPATCH_ID_CC(Quote)                      \
    DO_DISPATCH_ID_CC(ReadClock)                  \
    DO_DISPATCH_ID_CC(ReadOnlyControl)            \
    DO_DISPATCH_ID_CC(ReadPublic)                 \
    DO_DISPATCH_ID_CC(Rewrap)                     \
    DO_DISPATCH_ID_CC(RSA_Decrypt)                \
    DO_DISPATCH_ID_CC(RSA_Encrypt)                \
    DO_DISPATCH_ID_CC(SelfTest)                   \
    DO_DISPATCH_ID_CC(SequenceComplete)           \
    DO_DISPATCH_ID_CC(SequenceUpdate)             \
    DO_DISPATCH_ID_CC(SetAlgorithmSet)            \
    DO_DISPATCH_ID_CC(SetCapability)              \
    DO_DISPATCH_ID_CC(SetCommandCodeAuditStatus)  \
    DO_DISPATCH_ID_CC(SetPrimaryPolicy)           \
    DO_DISPATCH_ID_CC(Shutdown)                   \
    DO_DISPATCH_ID_CC(Sign)                       \
    DO_DISPATCH_ID_CC(StartAuthSession)           \
    DO_DISPATCH_ID_CC(Startup)                    \
    DO_DISPATCH_ID_CC(StirRandom)                 \
    DO_DISPATCH_ID_CC(TestParms)                  \
    DO_DISPATCH_ID_CC(Unseal)                     \
    DO_DISPATCH_ID_CC(VerifySignature)            \
    DO_DISPATCH_ID_CC(ZGen_2Phase)

// Expand the list of IDs to the enum as e.g., {
//     DISPATCH_ID_ACT_SetTimeout,
//     DISPATCH_ID_ActivateCredential,
//     ...
// };
//
#define DO_DISPATCH_ID(_id_) DISPATCH_ID_##_id_,
typedef PACKED_ENUM_BEGIN _DISPATCH_ID
{
    // Invalid or unspecified value.
    DISPATCH_ID_INVALID,
    DISPATCH_ID_VALUES
} DISPATCH_ID PACKED_ENUM_END;
#undef DO_DISPATCH_ID

// Generic command dispatch handler.
TPM_RC DispatchByID(void* in, void* out, DISPATCH_ID id);

// Look up the dispatch ID by command code, storing it in *id.
// Returns TPM_RC_COMMAND_CODE if the command code is not implemented on this TPM
TPM_RC DispatchIDFromCommandCode(TPM_CC commandCode, DISPATCH_ID* id);

typedef PACKED_STRUCT_BEGIN _FieldDispatchEntry
{
    // Note: If we ever have types with fields at offset > 0xffff, then we have
    // to double the size of this field.
    // Note that we can still have types whose overall size is greater than 64K,
    // but this just means there is an optimization advantage to having only one
    // such type per command (and putting it at the end of the parameter list).
    UINT16     targetOffset;
    MARSHAL_ID marshalID;
} FieldDispatchEntry PACKED_ENUM_END;

// A DispatchEntry holds the information necessary to handle input/output parsing
// for a particular command, including size checks.
typedef struct
{
    // The DispatchTable provides information about the types of data to marshal
    // and unmarshal for a single command. These are statically defined in
    // CommandDispatch.inl.
    //
    // ┌──────────────────────────────────────────────────────┐
    // │ Input Handles                                        |
    // ├──────────────────────────────────────────────────────┤
    // | Input Parameters Separator                           |
    // |   marshalID    = MARSHAL_ID_DISPATCH_TABLE_SEPARATOR |
    // |   targetOffset = START_INPUT_PARAMETERS              |
    // ├──────────────────────────────────────────────────────┤
    // | Input Parameters                                     |
    // ├──────────────────────────────────────────────────────┤
    // | Ouptut Handles Separator                             |
    // |   marshalID    = MARSHAL_ID_DISPATCH_TABLE_SEPARATOR |
    // |   targetOffset = START_OUTPUT_HANDLES                |
    // ├──────────────────────────────────────────────────────┤
    // | Output Handles                                       |
    // ├──────────────────────────────────────────────────────┤
    // | Ouptut Parameters Separator                          |
    // |   marshalID    = MARSHAL_ID_DISPATCH_TABLE_SEPARATOR |
    // |   targetOffset = START_OUTPUT_PARAMETERS             |
    // ├──────────────────────────────────────────────────────┤
    // | Output Parameters                                    |
    // └──────────────────────────────────────────────────────┘
    const FieldDispatchEntry* table;
    // Maximum input size for the command.
    UINT32 maxInSize;
    // Maximum output size for the command.
    UINT32 maxOutSize;
    // Offset of the Input Parameters Separator in `table`.
    UINT8 inParametersSeparator;
    // Offset of the Output Handles Separator in `table`.
    UINT8 outHandlesSeparator;
    // Offset of the Output Parameters Separator in `table`.
    UINT8 outParametersSeparator;
    // Total size of the `table`.
    UINT8 tableSize;
} DispatchEntry;

// Given a pointer to a DispatchEntry `d`, return the number of
// FieldDispatchEntries (COUNT) or a particular entry (NUM) for each named
// section of the DispatchTable.
#define DE_IN_HANDLES_COUNT(d)       d->inParametersSeparator
#define DE_IN_HANDLE_NUM(d, num)     d->table[num]
#define DE_IN_PARAMETERS_COUNT(d)    d->outHandlesSeparator - d->inParametersSeparator - 1
#define DE_IN_PARAMETER_NUM(d, num)  d->table[d->inParametersSeparator + 1 + num]
#define DE_OUT_HANDLES_COUNT(d)      d->outParametersSeparator - d->outHandlesSeparator - 1
#define DE_OUT_HANDLE_NUM(d, num)    d->table[d->outHandlesSeparator + 1 + num]
#define DE_OUT_PARAMETERS_COUNT(d)   d->tableSize - d->outParametersSeparator - 1
#define DE_OUT_PARAMETER_NUM(d, num) d->table[d->outParametersSeparator + 1 + num]

// Look up the dispatch entry by ID and stores it in *entry.
void GetDispatchEntry(DISPATCH_ID id, DispatchEntry* entry);

typedef TPM_RC (*VendorCommandHandler)(void* in, void* out);

// It is assumed that there are relatively few vendor commands. If needed, a
// "VENDOR_DISPATCH_ID" strategy based on the design of DISPATCH_ID could be
// employed here. For simplicity, `VendorDispatchId` is defined here to carry
// the function pointer to the command directly.
typedef struct
{
    TPM_CC                    commandCode;
    VendorCommandHandler      commandHandler;
    UINT32                    maxInSize;
    UINT32                    maxOutSize;
    const FieldDispatchEntry* table;
    UINT8                     tableSize;
} VendorDispatchId;

// Look up the dispatch entry in the vendorCommandDispatch table and store it in
// *entry, also storing the command handler in *handler if provided.
//
// Returns true if a matching entry was found, false otherwise.
BOOL GetVendorDispatchEntry(TPM_CC code, DispatchEntry* entry, VendorCommandHandler* handler);

#endif  // TPM_INCLUDE_PRIVATE_DISPATCH_ID_H
