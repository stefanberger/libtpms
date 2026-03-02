// SPDX-License-Identifier: BSD-2-Clause


//* Includes and Typedefs
#include "Tpm.h"
#include "Marshal.h"
#include "Commands.h"
#include "CommandDispatcher.h"

#if VENDOR_COMMAND_ARRAY_COUNT > 0
// This file is expected to define a const array of DispatchEntry called
// "vendorCommandDispatch" that handles the vendor-specific commands.
#  include "TpmConfiguration/VendorCommands/VendorCommandDispatch.inl"
#endif  // VENDOR_COMMAND_ARRAY_COUNT > 0

static TPM_RC
ParseHandleBufferForEntry(COMMAND* command, const DispatchEntry* entry)
{
    BYTE** handleBuffer     = &command->parameterBuffer;
    INT32* handleBufferSize = &command->parameterSize;

    for(int handleNum = 0; handleNum < entry->inHandlesCount; handleNum++)
    {
        // Unmarshal the handle.
        TPM_RC result = MarshalUnmarshalByID(&command->handles[handleNum],
                                             handleBuffer,
                                             handleBufferSize,
                                             FALSE,
                                             entry->inHandles[handleNum].marshalID);
        // If there was an error, add the handle number to the response code.
        if(result != TPM_RC_SUCCESS)
        {
            return result + TPM_RC_H + (TPM_RC_1 * (handleNum + 1));
        }
    }
    command->handleNum = entry->inHandlesCount;

    return TPM_RC_SUCCESS;
}

//** ParseHandleBuffer()
// Unmarshals the handle area of the command.
// This is separate from parameter marshaling and dispatch, because handles
// are processed much earlier in overall command processing (e.g., for sessions).
TPM_RC
ParseHandleBuffer(COMMAND* command)
{
    // Try to handle it as a normal command first.
    DISPATCH_ID id;
    if(TPM_RC_SUCCESS == DispatchIDFromCommandCode(command->code, &id))
    {
        DispatchEntry entry;
        GetDispatchEntry(id, &entry);
        return ParseHandleBufferForEntry(command, &entry);
    }

// Try to handle it as a vendor command.
#if VENDOR_COMMAND_ARRAY_COUNT > 0
    for(unsigned int i = 0; i < ARRAYSIZE(vendorCommandDispatch); i++)
    {
        const VendorDispatchEntry* entry = &vendorCommandDispatch[i];
        if(entry->commandCode == command->code)
        {
            return ParseHandleBufferForEntry(command, &entry->innerEntry);
        }
    }
#endif  // VENDOR_COMMAND_ARRAY_COUNT > 0

    TPM_DEBUG_PRINTF("Command code 0x%08x not handled by ParseHandleBuffer\n",
                     command->code);
    FAIL_RC(FATAL_ERROR_INTERNAL);
}

static TPM_RC
CommandDispatcherForEntry(COMMAND*             command,
                          const DispatchEntry* entry,
                          DISPATCH_ID          id,
                          VendorCommandHandler vendorHandler)
{
    BYTE** parmBuffer     = &command->parameterBuffer;
    INT32* parmBufferSize = &command->parameterSize;
    BYTE** rspParmBuffer  = &command->responseBuffer;
    // Note: We re-use command->parameterSize to store the size of
    // parameterBuffer (on input) and the size of responseBuffer (on output).

    // The command-specific code knows how many handles there are. This is for
    // cataloging the number of response handles
    command->handleNum = 0;

    // Get a buffer for the input parameters
    BYTE* commandIn = MemoryGetInBuffer(entry->maxInSize);
    // And the output parameters
    BYTE* commandOut = (BYTE*)MemoryGetOutBuffer(entry->maxOutSize);
    if(commandIn == NULL || commandOut == NULL)
    {
        TPM_DEBUG_PRINTF("Action buffer was insufficient for command code 0x%08x\n",
                         command->code);
        return TPM_RC_FAILURE;
    }

    // Copy any handles into the input structure.
    // These were already unmarshaled into command->handles.
    TPM_HANDLE* handles = &command->handles[0];
    for(int handleNum = 0; handleNum < entry->inHandlesCount; handleNum++)
    {
        // The entry records the offset of the location in the _In struct where
        // each handle needs to be copied.
        int offset = entry->inHandles[handleNum].targetOffset;

        // Copy each handle into that location.
        *(TPM_HANDLE*)&(commandIn[offset]) = *handles++;
    }

    // Unmarshal any input parameters into the input structure.
    for(int parmNum = 0; parmNum < entry->inParametersCount; parmNum++)
    {
        // The entry records the offset of the location in the _In struct where
        // each parameter needs to be unmarshaled.
        int offset = entry->inParameters[parmNum].targetOffset;

        // Unmarshal the parameter.
        TPM_RC result = MarshalUnmarshalByID(&commandIn[offset],
                                             parmBuffer,
                                             parmBufferSize,
                                             FALSE,
                                             entry->inParameters[parmNum].marshalID);
        // If there was an error, add the parameter number to the response code.
        if(result != TPM_RC_SUCCESS)
        {
            return result + TPM_RC_P + (TPM_RC_1 * (parmNum + 1));
        }
    }

    // Should have used all the bytes in the input
    if(*parmBufferSize != 0)
    {
        return TPM_RC_SIZE;
    }

    // Call the actual command handler.
    if(vendorHandler != NULL)
    {
        RETURN_IF_NOT_SUCCESS(vendorHandler(commandIn, commandOut));
    }
    else
    {
        RETURN_IF_NOT_SUCCESS(DispatchByID(commandIn, commandOut, id));
    }

    // Copy any handles from the output structure into command->handles.
    command->handleNum = 0;
    for(int handleNum = 0; handleNum < entry->outHandlesCount; handleNum++)
    {
        // The entry records the offset of the location in the _Out struct
        // whence each handle needs to be copied.
        int offset = entry->outHandles[handleNum].targetOffset;

        // Copy each handle from that location.
        command->handles[command->handleNum++] =
            *((TPM_HANDLE*)&(commandOut[offset]));
    }

    *parmBufferSize = entry->maxOutSize;

    // Marshal any output parameters into the output parameter buffer.
    for(int parmNum = 0; parmNum < entry->outParametersCount; parmNum++)
    {
        // The entry records the offset of the location in the _Out struct
        // whence each parameter needs to be marshaled.
        int offset = entry->outParameters[parmNum].targetOffset;

        // Marshal the parameter.
        TPM_RC result = MarshalUnmarshalByID(&commandOut[offset],
                                             rspParmBuffer,
                                             parmBufferSize,
                                             TRUE,
                                             entry->outParameters[parmNum].marshalID);

        // Any error marshaling results is considered an internal TPM error.
        if(result != TPM_RC_SUCCESS)
        {
            TPM_DEBUG_PRINTF("Internal error marshaling parameter %d for command "
                             "0x%x",
                             parmNum + 1,
                             command->code);
            FAIL_RC(FATAL_ERROR_INTERNAL);
        }
    }

    // Record the actual marshaled size of the parameters.
    *parmBufferSize = entry->maxOutSize - *parmBufferSize;

    return TPM_RC_SUCCESS;
}

static TPM_RC
CommandDispatcherInternal(COMMAND* command)
{
    // Try to handle it as a normal command first.
    DISPATCH_ID id;
    if(TPM_RC_SUCCESS == DispatchIDFromCommandCode(command->code, &id))
    {
        DispatchEntry entry;
        GetDispatchEntry(id, &entry);
        return CommandDispatcherForEntry(command, &entry, id, NULL);
    }

    // Try to handle it as a vendor command.
#if VENDOR_COMMAND_ARRAY_COUNT > 0
    if(ARRAYSIZE(vendorCommandDispatch) > 0)
    {
        for(unsigned int i = 0; i < ARRAYSIZE(vendorCommandDispatch); i++)
        {
            const VendorDispatchEntry* entry = &vendorCommandDispatch[i];
            if(entry->commandCode == command->code)
            {
                return CommandDispatcherForEntry(command,
                                                 &entry->innerEntry,
                                                 DISPATCH_ID_INVALID,
                                                 entry->commandHandler);
            }
        }
    }
#endif  // VENDOR_COMMAND_ARRAY_COUNT > 0

    TPM_DEBUG_PRINTF("Command code 0x%08x not handled by CommandDispatcher\n",
                     command->code);
    FAIL_RC(FATAL_ERROR_INTERNAL);
}

//** CommandDispatcher()
// Function to unmarshal the command parameters, call the selected action code, and
// marshal the response parameters.
TPM_RC
CommandDispatcher(COMMAND* command)
{
    MemoryIoBufferAllocationReset();
    TPM_RC result = CommandDispatcherInternal(command);
    MemoryIoBufferZero();
    return result;
}
