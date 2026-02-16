// SPDX-License-Identifier: BSD-2-Clause

#ifndef COMMAND_DISPATCHER_H
#define COMMAND_DISPATCHER_H

#include "Tpm.h"
#include "private/DispatchID.h"

// Example: TPM2_Create
typedef TPM_RC (*CommandHandler)(void* in, void* out);

// Macros to assist building a static DispatchTable for commands.
// See CommandDispatch.inl and VendorCommandDispatch.inl for usage.
#define FIELD_DISPATCH_ENTRY_INIT(_offset_, _dispatch_id_) \
    {(UINT16)(_offset_), (_dispatch_id_)}

#define MAKE_DISPATCH_ENTRY(_struct_, _dispatch_id_, _field_) \
    FIELD_DISPATCH_ENTRY_INIT(offsetof(_struct_, _field_), (_dispatch_id_))

#define MAKE_INPUT_DISPATCH_ENTRY_Inner2(_cmd_, _dispatch_id_, _field_) \
    MAKE_DISPATCH_ENTRY(_cmd_##_In, _dispatch_id_, _field_)

#define MAKE_INPUT_DISPATCH_ENTRY_Inner1(_cmd_, _dispatch_id_, _field_) \
    MAKE_INPUT_DISPATCH_ENTRY_Inner2(_cmd_, _dispatch_id_, _field_)

#define MAKE_INPUT_DISPATCH_ENTRY(_dispatch_id_, _field_) \
    MAKE_INPUT_DISPATCH_ENTRY_Inner1(CURRENT_TPM_COMMAND, _dispatch_id_, _field_)

#define MAKE_OUTPUT_DISPATCH_ENTRY_Inner2(_cmd_, _dispatch_id_, _field_) \
    MAKE_DISPATCH_ENTRY(_cmd_##_Out, _dispatch_id_, _field_)

#define MAKE_OUTPUT_DISPATCH_ENTRY_Inner1(_cmd_, _dispatch_id_, _field_) \
    MAKE_OUTPUT_DISPATCH_ENTRY_Inner2(_cmd_, _dispatch_id_, _field_)

#define MAKE_OUTPUT_DISPATCH_ENTRY(_dispatch_id_, _field_) \
    MAKE_OUTPUT_DISPATCH_ENTRY_Inner1(CURRENT_TPM_COMMAND, _dispatch_id_, _field_)

#define MAKE_DISPATCH_SEPARATOR(_type_) \
    FIELD_DISPATCH_ENTRY_INIT((_type_), MARSHAL_ID_DISPATCH_TABLE_SEPARATOR)

#define MAKE_DISPATCH_TABLE_Inner2(_command_, ...) \
    const FieldDispatchEntry _command_##_DispatchTable[] = {__VA_ARGS__}
#define MAKE_DISPATCH_TABLE_Inner1(_command_, ...) \
    MAKE_DISPATCH_TABLE_Inner2(_command_, __VA_ARGS__)
#define MAKE_DISPATCH_TABLE(...) \
    MAKE_DISPATCH_TABLE_Inner1(CURRENT_TPM_COMMAND, __VA_ARGS__)

// Helper macro to build a VendorDispatchId for vendor commands.
#define MAKE_VENDOR_DISPATCH_ID_Inner2(_command_)                    \
    {                                                                \
        .commandCode    = TPM_CC_##_command_,                        \
        .commandHandler = (VendorCommandHandler) & TPM2_##_command_, \
        .maxInSize      = sizeof(_command_##_In),                    \
        .maxOutSize     = sizeof(_command_##_Out),                   \
        .table          = _command_##_DispatchTable,                 \
        .tableSize      = ARRAYSIZE(_command_##_DispatchTable),      \
    }

#define MAKE_VENDOR_DISPATCH_ID_Inner1(_command_) \
    MAKE_VENDOR_DISPATCH_ID_Inner2(_command_)
#define MAKE_VENDOR_DISPATCH_ID(_command_) MAKE_VENDOR_DISPATCH_ID_Inner1(_command_)

#endif  // COMMAND_DISPATCHER_H
