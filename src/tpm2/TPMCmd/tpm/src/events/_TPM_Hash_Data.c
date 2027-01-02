// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"

// This function is called to process a _TPM_Hash_Data indication.
LIB_EXPORT BOOL _TPM_Hash_Data(uint32_t dataSize,   // IN: size of data to be extend
                               unsigned char* data  // IN: data buffer
)
{
    UINT32           i;
    SEQUENCE_OBJECT* sequenceObject;
    TPMI_DH_PCR      pcrHandle = TPMIsStarted() ? PCR_FIRST + DRTM_PCR
                                                : PCR_FIRST + HCRTM_PCR;

    // If there is no DRTM sequence object, then _TPM_Hash_Start
    // was not called so this function returns without doing
    // anything.
    if(g_DRTMHandle == TPM_RH_UNASSIGNED)
    {
        // do not enter failure mode because this is an ordering issue that
        // can be triggered by a BIOS issue, not an internal failure.
        return FALSE;
    }

    sequenceObject = (SEQUENCE_OBJECT*)HandleToObject(g_DRTMHandle);
    pAssert_BOOL(sequenceObject != NULL);
    pAssert_BOOL(sequenceObject->attributes.eventSeq);

    // For each of the implemented hash algorithms, update the digest with the
    // data provided.
    for(i = 0; i < HASH_COUNT; i++)
    {
        // make sure that the PCR is implemented for this algorithm
        if(PcrIsAllocated(pcrHandle, sequenceObject->state.hashState[i].hashAlg))
            // Update sequence object
            CryptoHash_DigestUpdate(
                &sequenceObject->state.hashState[i], dataSize, data);
    }

    return TRUE;
}
