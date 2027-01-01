// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "Commands.h"
#include "private/DispatchID.h"

TPM_RC DispatchByID(void* in, void* out, DISPATCH_ID id)
{

// This will get plugged into each value in DISPATCH_ID_VALUES inside the switch statement.
#define DO_DISPATCH_ID(_id_) \
    case DISPATCH_ID_##_id_: \
        return TPM2_##_id_(in, out);

    switch(id)
    {
        DISPATCH_ID_VALUES
        // TODO: Explore whether telling the compiler that this is not possible
        // can make the code even smaller. "Unchecked Unreachable"
        case DISPATCH_ID_INVALID:
        default:
            TPM_DEBUG_PRINTF(
                "DispatchByID was given unsupported DISPATCH_ID value %d\n", id);
            FAIL_RC(FATAL_ERROR_INTERNAL);
    };

#undef DO_DISPATCH_ID
}

TPM_RC DispatchIDFromCommandCode(TPM_CC commandCode, DISPATCH_ID* id)
{

#define DO_DISPATCH_ID(_id_)      \
    case TPM_CC_##_id_:           \
        *id = DISPATCH_ID_##_id_; \
        return TPM_RC_SUCCESS;

    switch(commandCode)
    {
        DISPATCH_ID_VALUES
    }
    return TPM_RC_COMMAND_CODE;

#undef DO_DISPATCH_ID
}

// This file is expected to define a bunch of static arrays named after each
// command that can be used to populate a DispatchEntry.
#include "CommandDispatch.inl"

static // libtpms added
void PopulateDispatchEntry(DispatchEntry*            entry,
                           const FieldDispatchEntry* dispatchTable,
                           int                       dispatchTableSize)
{
    entry->table     = dispatchTable;
    entry->tableSize = (UINT8)dispatchTableSize;
    for(UINT8 i = 0; i < dispatchTableSize; i++)
    {
        // Find the separators and use them to populate the entry
        if(dispatchTable[i].marshalID == MARSHAL_ID_DISPATCH_TABLE_SEPARATOR)
        {
            switch(dispatchTable[i].targetOffset)
            {
                case START_INPUT_PARAMETERS:
                    entry->inParametersSeparator = i;
                    break;
                case START_OUTPUT_HANDLES:
                    entry->outHandlesSeparator = i;
                    break;
                case START_OUTPUT_PARAMETERS:
                    entry->outParametersSeparator = i;
                    break;
            }
        }
    }
}

void GetDispatchEntry(DISPATCH_ID id, DispatchEntry* entry)
{

#define DO_DISPATCH_ID(_id_)                                               \
    case DISPATCH_ID_##_id_:                                               \
        entry->maxInSize  = sizeof(_id_##_In);                             \
        entry->maxOutSize = sizeof(_id_##_Out);                            \
        PopulateDispatchEntry(                                             \
            entry, _id_##_DispatchTable, ARRAYSIZE(_id_##_DispatchTable)); \
        break;

    switch(id)
    {
        DISPATCH_ID_VALUES
        case DISPATCH_ID_INVALID:
        default:
            TPM_DEBUG_PRINTF(
                "GetDispatchEntry was given unsupported DISPATCH_ID value %d\n", id);
            FAIL_VOID(FATAL_ERROR_INTERNAL);
    }

#undef DO_DISPATCH_ID
}

#if VENDOR_COMMAND_ARRAY_COUNT > 0
// This file is expected to define a const array of DispatchEntry called
// "vendorCommandDispatch" that handles the vendor-specific commands.
#  include "TpmConfiguration/VendorCommands/VendorCommandDispatch.inl"
//#endif  // VENDOR_COMMAND_ARRAY_COUNT > 0		// libtpms changed

BOOL GetVendorDispatchEntry(TPM_CC code, DispatchEntry* entry, VendorCommandHandler* handler)
{
    for(unsigned int i = 0; i < ARRAYSIZE(vendorCommandDispatch); i++)
    {
        const VendorDispatchId* vid = &vendorCommandDispatch[i];
        if(vid->commandCode == code)
        {
            entry->maxInSize = vid->maxInSize;
            entry->maxOutSize = vid->maxOutSize;
            PopulateDispatchEntry(entry, vid->table, vid->tableSize);
            if(handler)
            {
                *handler = vid->commandHandler;
            }
            return TRUE;
        }
    }
    return FALSE;
}
#endif  // VENDOR_COMMAND_ARRAY_COUNT > 0		// libtpms moved this line

