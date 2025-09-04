// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
/*
    This clause contains the functions used for ticket computations.
*/

//** Includes
#include "Tpm.h"
#include "Marshal.h"

//** Functions

//*** CryptoCommon_TicketIsSafe()
// This function indicates if producing a ticket is safe.
// It checks if the leading bytes of an input buffer is TPM_GENERATED_VALUE
// or its substring of canonical form.  If so, it is not safe to produce ticket
// for an input buffer claiming to be TPM generated buffer
//  Return Type: BOOL
//      TRUE(1)         safe to produce ticket
//      FALSE(0)        not safe to produce ticket
BOOL CryptoCommon_TicketIsSafe(TPM2B* buffer)
{
    TPM_CONSTANTS32 valueToCompare = TPM_GENERATED_VALUE;
    BYTE            bufferToCompare[sizeof(valueToCompare)];
    BYTE*           marshalBuffer     = bufferToCompare;
    INT32           marshalBufferSize = sizeof(bufferToCompare);
    //
    // If the buffer size is less than the size of TPM_GENERATED_VALUE, assume
    // it is not safe to generate a ticket
    if(buffer->size < sizeof(valueToCompare))
        return FALSE;
    TPM_CONSTANTS32_Marshal(&valueToCompare, &marshalBuffer, &marshalBufferSize);
    if(MemoryEqual(buffer->buffer, bufferToCompare, sizeof(valueToCompare)))
        return FALSE;
    else
        return TRUE;
}

//*** CryptoCommon_TicketComputeVerified()
// This function creates a TPMT_TK_VERIFIED ticket.
/*(See part 2 specification)
//  The ticket is computed as:
//      HMAC(proof, (TPM_ST_VERIFIED | digest | keyName))
//  Where:
//      HMAC()              an HMAC using the hash of proof
//      proof               a TPM secret value associated with the hierarchy
//                          associated with keyName
//      TPM_ST_VERIFIED     a value to differentiate the tickets
//      digest              the signed digest
//      keyName             the Name of the key that signed digest
*/
TPM_RC CryptoCommon_TicketComputeVerified(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy constant for ticket
    TPM2B_DIGEST*     digest,     // IN: digest
    TPM2B_NAME*       keyName,    // IN: name of key that signed the values
    TPMT_TK_VERIFIED* ticket      // OUT: verified ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;
    //
    // Fill in ticket fields
    ticket->tag       = TPM_ST_VERIFIED;
    ticket->hierarchy = hierarchy;
    result            = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Start HMAC using the proof value of the hierarchy as the HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_VERIFIED
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ST), ticket->tag);
    //  digest
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &digest->b);
    // key name
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &keyName->b);
    // done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_TicketComputeAuth()
// This function creates a TPMT_TK_AUTH ticket.
/*(See part 2 specification)
//  The ticket is computed as:
//      HMAC(proof, (type || timeout || timeEpoch || cpHash
//                        || policyRef || keyName))
//  where:
//      HMAC()      an HMAC using the hash of proof
//      proof       a TPM secret value associated with the hierarchy of the key
//                  associated with keyName.
//      type        a value to differentiate the tickets.  It could be either
//                  TPM_ST_AUTH_SECRET or TPM_ST_AUTH_SIGNED
//      timeout     TPM-specific value indicating when the authorization expires
//      timeEpoch   TPM-specific value indicating the epoch for the timeout
//      cpHash      optional hash (digest only) of the authorized command
//      policyRef   optional reference to a policy value
//      keyName name of the key that signed the authorization
*/
TPM_RC CryptoCommon_TicketComputeAuth(
    TPM_ST            type,            // IN: the type of ticket.
    TPMI_RH_HIERARCHY hierarchy,       // IN: hierarchy constant for ticket
    UINT64            timeout,         // IN: timeout
    BOOL              expiresOnReset,  // IN: flag to indicate if ticket expires on
                                       //      TPM Reset
    TPM2B_DIGEST* cpHashA,             // IN: input cpHashA
    TPM2B_NONCE*  policyRef,           // IN: input policyRef
    TPM2B_NAME*   entityName,          // IN: name of entity
    TPMT_TK_AUTH* ticket               // OUT: Created ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;
    //
    // Get proper proof
    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Fill in ticket fields
    ticket->tag       = type;
    ticket->hierarchy = hierarchy;

    // Start HMAC with hierarchy proof as the HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_AUTH_SECRET or TPM_ST_AUTH_SIGNED,
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(UINT16), ticket->tag);
    // cpHash
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &cpHashA->b);
    //  policyRef
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &policyRef->b);
    //  keyName
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &entityName->b);
    //  timeout
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(timeout), timeout);
    if(timeout != 0)
    {
        //  epoch
        CryptoCommon_DigestUpdateInt(
            &hmacState.hashState, sizeof(CLOCK_NONCE), g_timeEpoch);
        // reset count
        if(expiresOnReset)
            CryptoCommon_DigestUpdateInt(
                &hmacState.hashState, sizeof(gp.totalResetCount), gp.totalResetCount);
    }
    // done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_TicketComputeHashCheck()
// This function creates a TPMT_TK_HASHCHECK ticket.
/*(See part 2 specification)
//  The ticket is computed as:
//      HMAC(proof, (TPM_ST_HASHCHECK || digest ))
//  where:
//      HMAC()  an HMAC using the hash of proof
//      proof   a TPM secret value associated with the hierarchy
//      TPM_ST_HASHCHECK
//              a value to differentiate the tickets
//      digest  the digest of the data
*/
TPM_RC CryptoCommon_TicketComputeHashCheck(
    TPMI_RH_HIERARCHY  hierarchy,  // IN: hierarchy constant for ticket
    TPM_ALG_ID         hashAlg,    // IN: the hash algorithm for 'digest'
    TPM2B_DIGEST*      digest,     // IN: input digest
    TPMT_TK_HASHCHECK* ticket      // OUT: Created ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;
    //
    // Get proper proof
    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Fill in ticket fields
    ticket->tag       = TPM_ST_HASHCHECK;
    ticket->hierarchy = hierarchy;

    // Start HMAC using hierarchy proof as HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_HASHCHECK
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ST), ticket->tag);
    //  hash algorithm
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(hashAlg), hashAlg);
    //  digest
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &digest->b);
    // done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_TicketComputeCreation()
// This function creates a TPMT_TK_CREATION ticket.
/*(See part 2 specification)
// The ticket is computed as:
//      HMAC(proof, (TPM_ST_CREATION || Name || hash(TPMS_CREATION_DATA)))
//  Where:
//  HMAC()  an HMAC using the hash of proof
//  proof   a TPM secret value associated with the hierarchy associated with Name
//  TPM_ST_VERIFIED     a value to differentiate the tickets
//  Name    the Name of the object to which the creation data is to be associated
//  TPMS_CREATION_DATA  the creation data structure associated with Name
*/
TPM_RC CryptoCommon_TicketComputeCreation(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy for ticket
    TPM2B_NAME*       name,       // IN: object name
    TPM2B_DIGEST*     creation,   // IN: creation hash
    TPMT_TK_CREATION* ticket      // OUT: created ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;

    // Get proper proof
    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Fill in ticket fields
    ticket->tag       = TPM_ST_CREATION;
    ticket->hierarchy = hierarchy;

    // Start HMAC using hierarchy proof as HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_CREATION
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ST), ticket->tag);
    //  name if provided
    if(name != NULL)
        CryptoCommon_DigestUpdate2B(&hmacState.hashState, &name->b);
    //  creation hash
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &creation->b);
    // Done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}
