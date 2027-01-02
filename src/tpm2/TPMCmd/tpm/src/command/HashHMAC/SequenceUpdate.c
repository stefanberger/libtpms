// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "SequenceUpdate_fp.h"

#if CC_SequenceUpdate  // Conditional expansion of this file

/*(See part 3 specification)
// This function is used to add data to a sequence object.
*/
//  Return Type: TPM_RC
//      TPM_RC_MODE             'sequenceHandle' does not reference a hash or HMAC
//                              sequence object
TPM_RC
TPM2_SequenceUpdate(SequenceUpdate_In*  in,   // IN: input parameter list
                    SequenceUpdate_Out* out)  // OUT: Empty
{
    OBJECT*          object;
    SEQUENCE_OBJECT* sequenceObject;

    // Out parameter is not referenced in command action
    NOT_REFERENCED(out);

    // Input Validation

    // Get sequence object pointer
    object         = HandleToObject(in->sequenceHandle);
    sequenceObject = (SEQUENCE_OBJECT*)object;

    // Check that referenced object is a sequence object.
    if(!ObjectIsSequence(object))
        return TPM_RCS_MODE + RC_SequenceUpdate_sequenceHandle;

    pAssert_RC(object != NULL);
    // Internal Data Update

    if(object->attributes.eventSeq == SET)
    {
        // Update event sequence object
        UINT32 i;
        for(i = 0; i < HASH_COUNT; i++)
        {
            // Update sequence object
            CryptoCommon_DigestUpdate2B(&sequenceObject->state.hashState[i],
                                        &in->buffer.b);
        }
    }
    else
    {
        // Update hash/HMAC sequence object
        if(sequenceObject->attributes.hashSeq == SET)
        {
            // Is this the first block of the sequence
            if(sequenceObject->attributes.firstBlock == CLEAR)
            {
                // If so, indicate that first block was received
                sequenceObject->attributes.firstBlock = SET;

                // Check the first block to see if the first block can contain
                // the TPM_GENERATED_VALUE.  If it does, it is not safe for
                // a ticket.
                if(CryptoCommon_TicketIsSafe(&in->buffer.b))
                    sequenceObject->attributes.ticketSafe = SET;
            }
            // Update sequence object hash/HMAC stack
            CryptoCommon_DigestUpdate2B(&sequenceObject->state.hashState[0],
                                        &in->buffer.b);
        }
        else if(object->attributes.hmacSeq == SET)
        {
            // Update sequence object HMAC stack
            CryptoCommon_DigestUpdate2B(&sequenceObject->state.hmacState.hashState,
                                        &in->buffer.b);
        }
    }
    return TPM_RC_SUCCESS;
}

#endif  // CC_SequenceUpdate
