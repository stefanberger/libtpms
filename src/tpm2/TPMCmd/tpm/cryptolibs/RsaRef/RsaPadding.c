
#include "CryptRsaLib.h"
#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

#if !USE_OPENSSL_FUNCTIONS_RSA         // libtpms added

//*** TpmRsa_OaepEncode()
// This function performs OAEP padding. The size of the buffer to receive the
// OAEP padded data must equal the size of the modulus
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE     'hashAlg' is not valid or message size is too large
//
TPM_RC TpmRsa_OaepEncode(
    TPM2B*       padded,   // OUT: the pad data
    TPM_ALG_ID   hashAlg,  // IN: algorithm to use for padding
    const TPM2B* label,    // IN: null-terminated string (may be NULL)
    TPM2B*       message,  // IN: the message being padded
    RAND_STATE*  rand      // IN: the random number generator to use
)
{
    INT32  padLen;
    INT32  dbSize;
    INT32  i;
    BYTE   mySeed[MAX_DIGEST_SIZE];
    BYTE*  seed = mySeed;
    UINT16 hLen = CryptHashGetDigestSize(hashAlg);
    BYTE   mask[MAX_RSA_KEY_BYTES];
    BYTE*  pp;
    BYTE*  pm;
    TPM_RC retVal = TPM_RC_SUCCESS;

    pAssert(padded != NULL && message != NULL);

    // A value of zero is not allowed because the KDF can't produce a result
    // if the digest size is zero.
    if(hLen == 0)
        return TPM_RC_VALUE;

    // Basic size checks
    //  make sure digest isn't too big for key size
    if(padded->size < (2 * hLen) + 2)
        ERROR_EXIT(TPM_RC_HASH);

    // and that message will fit messageSize <= k - 2hLen - 2
    if(message->size > (padded->size - (2 * hLen) - 2))
        ERROR_EXIT(TPM_RC_VALUE);

    // Hash L even if it is null
    // Offset into padded leaving room for masked seed and byte of zero
    pp = &padded->buffer[hLen + 1];
    if(CryptHashBlock(hashAlg, label->size, (BYTE*)label->buffer, hLen, pp) != hLen)
        ERROR_EXIT(TPM_RC_FAILURE);

    // concatenate PS of k  mLen  2hLen  2
    padLen = padded->size - message->size - (2 * hLen) - 2;
    MemorySet(&pp[hLen], 0, padLen);
    pp[hLen + padLen] = 0x01;
    padLen += 1;
    memcpy(&pp[hLen + padLen], message->buffer, message->size);

    // The total size of db = hLen + pad + mSize;
    dbSize = hLen + padLen + message->size;

    DRBG_Generate(rand, mySeed, (UINT16)hLen);
    if( _plat__InFailureMode())
        ERROR_EXIT(TPM_RC_FAILURE);
    // mask = MGF1 (seed, nSize  hLen  1)
    CryptMGF_KDF(dbSize, mask, hashAlg, hLen, seed, 0);

    // Create the masked db
    pm = mask;
    for(i = dbSize; i > 0; i--)
        *pp++ ^= *pm++;
    pp = &padded->buffer[hLen + 1];

    // Run the masked data through MGF1
    if(CryptMGF_KDF(hLen, &padded->buffer[1], hashAlg, dbSize, pp, 0)
       != (unsigned)hLen)
        ERROR_EXIT(TPM_RC_VALUE);
    // Now XOR the seed to create masked seed
    pp = &padded->buffer[1];
    pm = seed;
    for(i = hLen; i > 0; i--)
        *pp++ ^= *pm++;
    // Set the first byte to zero
    padded->buffer[0] = 0x00;
Exit:
    return retVal;
}

//*** TpmRsa_OaepDecode()
// This function performs OAEP padding checking. The size of the buffer to receive
// the recovered data. If the padding is not valid, the 'dSize' size is set to zero
// and the function returns TPM_RC_VALUE.
//
// The 'dSize' parameter is used as an input to indicate the size available in the
// buffer.

// If insufficient space is available, the size is not changed and the return code
// is TPM_RC_VALUE.
//
//  Return Type: TPM_RC
//      TPM_RC_VALUE        the value to decode was larger than the modulus, or
//                          the padding is wrong or the buffer to receive the
//                          results is too small
//
//
TPM_RC TpmRsa_OaepDecode(
    TPM2B*       dataOut,  // OUT: the recovered data
    TPM_ALG_ID   hashAlg,  // IN: algorithm to use for padding
    const TPM2B* label,    // IN: null-terminated string (may be NULL)
    TPM2B*       padded    // IN: the padded data
)
{
    UINT32 i, j, k, l;
    BYTE   seedMask[MAX_DIGEST_SIZE];
    UINT32 hLen = CryptHashGetDigestSize(hashAlg);

    BYTE   mask[MAX_RSA_KEY_BYTES];
    BYTE*  pp;
    BYTE*  pm;
    TPM_RC retVal;
    BOOL   bad = FALSE;
    NUMBYTES sizemask;

    // Strange size (anything smaller can't be an OAEP padded block)
    // Also check for no leading 0
    // padded->size should be the size of an RSA public key (128/256/384)
    if(padded->size < (unsigned)((2 * hLen) + 2))
       ERROR_EXIT(TPM_RC_VALUE);
    bad |= (padded->buffer[0] != 0);
    // Use the hash size to determine what to put through MGF1 in order
    // to recover the seedMask
    CryptMGF_KDF(hLen,
                 seedMask,
                 hashAlg,
                 padded->size - hLen - 1,
                 &padded->buffer[hLen + 1],
                 0);

    // Recover the seed into seedMask
    pAssert(hLen <= sizeof(seedMask));
    pp = &padded->buffer[1];
    pm = seedMask;
    for(i = hLen; i > 0; i--)
        *pm++ ^= *pp++;

    // Use the seed to generate the data mask
    CryptMGF_KDF(padded->size - hLen - 1, mask, hashAlg, hLen, seedMask, 0);

    // Use the mask generated from seed to recover the padded data
    pp = &padded->buffer[hLen + 1];
    pm = mask;
    for(i = (padded->size - hLen - 1); i > 0; i--)
        *pm++ ^= *pp++;

    // Make sure that the recovered data has the hash of the label
    // Put trial value in the seed mask
    if((CryptHashBlock(hashAlg, label->size, (BYTE*)label->buffer, hLen, seedMask))
       != hLen)
        FAIL(FATAL_ERROR_INTERNAL);
    bad |= (CRYPTO_memcmp(seedMask, mask, hLen) != 0);

    // find the start of the data in constant-time (continue loop once found)
    pm = &mask[hLen];
    i = 0;
    for(l = (UINT32)padded->size - (2 * hLen) - 1; l > 0; l--)
    {
        UINT32 is_nonzero = (*pm != 0);  // 0 or 1
        UINT32 not_found_yet = (i == 0); // 1 if we haven't found a non-zero yet
        // Latch position on first non-zero: if is_nonzero AND not_found_yet, set j = i
        i |= (l & (0 - (is_nonzero & not_found_yet)));
        pm++;
    }
    // adjust pm according to 'i'; we would have left the loop once (*pm++ != 0)
    pm = &mask[(UINT32)padded->size - hLen - i];
    // If we ran out of data or didn't end with 0x01, then return an error
    bad |= i == 0;
    // pm is at least at offset of hLen + 1 into mask => pm[-1] will not be out-of-bounds
    bad |= pm[-1] != 0x01;

    // pm should be pointing at the first part of the data
    // and i is one greater than the number of bytes to move
    i -= (i > 0);
    bad |= i > dataOut->size;

    // Limit i to dataOut->size;
    j = i;
    k = dataOut->size;
    if(i > k)
        i = k;
    else
        i = j;

    memcpy(dataOut->buffer, pm, i);
    dataOut->size = (UINT16)i;
    retVal = bad ? TPM_RC_VALUE : TPM_RC_SUCCESS;

 Exit:
    sizemask = retVal != TPM_RC_SUCCESS ? 0 : ~0;
    dataOut->size &= sizemask;

    return retVal;
}

//*** PKCS1v1_5Encode()
// This function performs the encoding for RSAES-PKCS1-V1_5-ENCRYPT as defined in
// PKCS#1V2.1
//  Return Type: TPM_RC
//      TPM_RC_VALUE     message size is too large
//
TPM_RC TpmRsa_RSAES_PKCS1v1_5Encode(TPM2B* padded,   // OUT: the pad data
                                    TPM2B* message,  // IN: the message being padded
                                    RAND_STATE* rand)
{
    UINT32 ps = padded->size - message->size - 3;
    //
    if(message->size > padded->size - 11)
        return TPM_RC_VALUE;
    // move the message to the end of the buffer
    memcpy(&padded->buffer[padded->size - message->size],
           message->buffer,
           message->size);
    // Set the first byte to 0x00 and the second to 0x02
    padded->buffer[0] = 0;
    padded->buffer[1] = 2;

    // Fill with random bytes
    DRBG_Generate(rand, &padded->buffer[2], (UINT16)ps);
    if(_plat__InFailureMode())
        return TPM_RC_FAILURE;

    // Set the delimiter for the random field to 0
    padded->buffer[2 + ps] = 0;

    // Now, the only messy part. Make sure that all the 'ps' bytes are non-zero
    // In this implementation, use the value of the current index
    for(ps++; ps > 1; ps--)
    {
        if(padded->buffer[ps] == 0)
            padded->buffer[ps] = 0x55;  // In the < 0.5% of the cases that the
                                        // random value is 0, just pick a value to
                                        // put into the spot.
    }
    return TPM_RC_SUCCESS;
}

//*** TpmRsa_RSAES_Decode()
// This function performs the decoding for RSAES-PKCS1-V1_5-ENCRYPT as defined in
// PKCS#1V2.1
//
//  Return Type: TPM_RC
//      TPM_RC_FAIL      decoding error or results would no fit into provided buffer
//
TPM_RC TpmRsa_RSAES_Decode(TPM2B* message,  // OUT: the recovered message
                           TPM2B* coded     // IN: the encoded message
)
{
    BOOL   fail = FALSE;
    UINT16 pSize;

    fail = (coded->size < 11);
    fail = (coded->buffer[0] != 0x00) | fail;
    fail = (coded->buffer[1] != 0x02) | fail;
    for(pSize = 2; pSize < coded->size; pSize++)
    {
        if(coded->buffer[pSize] == 0)
            break;
    }
    pSize++;

    // Make sure that pSize has not gone over the end and that there are at least 8
    // bytes of pad data.
    fail = (pSize > coded->size) | fail;
    fail = ((pSize - 2) <= 8) | fail;
    if((message->size < (UINT16)(coded->size - pSize)) || fail)
        return TPM_RC_VALUE;
    message->size = coded->size - pSize;
    MemoryCopy(message->buffer, &coded->buffer[pSize], coded->size - pSize);
    return TPM_RC_SUCCESS;
}

#endif
