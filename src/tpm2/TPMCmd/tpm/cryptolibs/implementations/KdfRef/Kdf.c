// SPDX-License-Identifier: BSD-2-Clause

#define _CRYPT_HASH_C_
#include "Tpm.h"

#if USE_OPENSSL_FUNCTIONS_SSKDF
# include "Helpers_fp.h"
# include <openssl/kdf.h>
# include <openssl/core_names.h>
#endif

//*** CryptoKdf_LibInit()
// This function is called at _TPM_Init.
LIB_EXPORT BOOL CryptoKdf_LibInit(void)
{
    return TRUE;
}

//*** CryptoKdf_LibStartup()
// This function is called at TPM2_Startup().
LIB_EXPORT BOOL CryptoKdf_LibStartup(void)
{
    return TRUE;
}

#if SIMULATION
//*** CryptoKdf_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoKdf_LibSimulationEnd(void)
{
}
#endif  // SIMULATION

//** Mask and Key Generation Functions
//*** CryptMGF_KDF()
// This function performs MGF1/KDF1 or KDF2 using the selected hash. KDF1 and KDF2 are
// T('n') = T('n'-1) || H('seed' || 'counter') with the difference being that, with
// KDF1, 'counter' starts at 0 but with KDF2, 'counter' starts at 1. The caller
// determines which version by setting the initial value of counter to either 0 or 1.
// Note: Any value that is not 0 is considered to be 1.
//
// This function returns the length of the mask produced which
// could be zero if the digest algorithm is not supported
//  Return Type: UINT16
//      0       hash algorithm was TPM_ALG_NULL
//    > 0       should be the same as 'mSize'
LIB_EXPORT UINT16 CryptMGF_KDF(UINT32 mSize,  // IN: length of the mask to be produced
                               BYTE*  mask,   // OUT: buffer to receive the mask
                               TPM_ALG_ID hashAlg,   // IN: hash to use
                               UINT32     seedSize,  // IN: size of the seed
                               BYTE*      seed,      // IN: seed size
                               UINT32     counter    // IN: counter initial value
)
{
    HASH_STATE hashState;
    PHASH_DEF  hDef = CryptoHash_GetHashDef(hashAlg);
    UINT32     hLen;
    UINT32     bytes;
    //
    // If there is no digest to compute return
    if((hDef->digestSize == 0) || (mSize == 0))
        return 0;
    if(counter != 0)
        counter = 1;
    hLen = hDef->digestSize;
    for(bytes = 0; bytes < mSize; bytes += hLen)
    {
        // Start the hash and include the seed and counter
        CryptoHash_HashStart(&hashState, hashAlg);
        CryptoHash_DigestUpdate(&hashState, seedSize, seed);
        CryptoCommon_DigestUpdateInt(&hashState, 4, counter);
        // Get as much as will fit.
        CryptoHash_HashEnd(&hashState, MIN((mSize - bytes), hLen), &mask[bytes]);
        counter++;
    }
    return (UINT16)mSize;
}

//*** CryptoKdf_KDFa()
// This function performs the key generation according to Part 1 of the
// TPM specification.
//
// This function returns the number of bytes generated which may be zero.
//
// The 'key' and 'keyStream' pointers are not allowed to be NULL. The other
// pointer values may be NULL. The value of 'sizeInBits' must be no larger
// than (2^18)-1 = 256K bits (32385 bytes).
//
// The 'once' parameter is set to allow incremental generation of a large
// value. If this flag is TRUE, 'sizeInBits' will be used in the HMAC computation
// but only one iteration of the KDF is performed. This would be used for
// XOR obfuscation so that the mask value can be generated in digest-sized
// chunks rather than having to be generated all at once in an arbitrarily
// large buffer and then XORed into the result. If 'once' is TRUE, then
// 'sizeInBits' must be a multiple of 8.
//
// Any error in the processing of this command is considered fatal.
//  Return Type: UINT16
//     0            hash algorithm is not supported or is TPM_ALG_NULL
//    > 0           the number of bytes in the 'keyStream' buffer
LIB_EXPORT UINT16 CryptoKdf_KDFa(
    TPM_ALG_ID   hashAlg,       // IN: hash algorithm used in HMAC
    const TPM2B* key,           // IN: HMAC key
    const TPM2B* label,         // IN: a label for the KDF
    const TPM2B* contextU,      // IN: context U
    const TPM2B* contextV,      // IN: context V
    UINT32       sizeInBits,    // IN: size of generated key in bits
    BYTE*        keyStream,     // OUT: key buffer
    UINT32*      counterInOut,  // IN/OUT: caller may provide the iteration
                                //     counter for incremental operations to
                                //     avoid large intermediate buffers.
    UINT16 blocks               // IN: If non-zero, this is the maximum number
                                //     of blocks to be returned, regardless
                                //     of sizeInBits
)
{
    UINT32     counter = 0;  // counter value
    INT16      bytes;        // number of bytes to produce
    UINT16     generated;    // number of bytes generated
    BYTE*      stream = keyStream;
    HMAC_STATE hState;
    UINT16     digestSize = CryptoCommon_HashGetDigestSize(hashAlg);

    pAssert_ZERO(key != NULL && keyStream != NULL);

    TPM_DO_SELF_TEST(TPM_ALG_KDF1_SP800_108);

    if(digestSize == 0)
        return 0;

    if(counterInOut != NULL)
        counter = *counterInOut;

    // If the size of the request is larger than the numbers will handle,
    // it is a fatal error.
    pAssert_ZERO(((sizeInBits + 7) / 8) <= INT16_MAX);

    // The number of bytes to be generated is the smaller of the sizeInBits bytes or
    // the number of requested blocks. The number of blocks is the smaller of the
    // number requested or the number allowed by sizeInBits. A partial block is
    // a full block.
    bytes = (blocks > 0) ? blocks * digestSize : (UINT16)BITS_TO_BYTES(sizeInBits);
    generated = bytes;

    // Generate required bytes
    for(; bytes > 0; bytes -= digestSize)
    {
        counter++;
        // Start HMAC
        if(CryptoHash_HmacStart(&hState, hashAlg, key->size, key->buffer) == 0)
            return 0;
        // Adding counter
        CryptoCommon_DigestUpdateInt(&hState.hashState, 4, counter);

        // Adding label
        if(label != NULL)
            HASH_DATA(&hState.hashState, label->size, (BYTE*)label->buffer);
        // Add a null. SP108 is not very clear about when the 0 is needed but to
        // make this like the previous version that did not add an 0x00 after
        // a null-terminated string, this version will only add a null byte
        // if the label parameter did not end in a null byte, or if no label
        // is present.
        if((label == NULL) || (label->size == 0)
           || (label->buffer[label->size - 1] != 0))
            CryptoCommon_DigestUpdateInt(&hState.hashState, 1, 0);
        // Adding contextU
        if(contextU != NULL)
            HASH_DATA(&hState.hashState, contextU->size, contextU->buffer);
        // Adding contextV
        if(contextV != NULL)
            HASH_DATA(&hState.hashState, contextV->size, contextV->buffer);
        // Adding size in bits
        CryptoCommon_DigestUpdateInt(&hState.hashState, 4, sizeInBits);

        // Complete and put the data in the buffer
        CryptoHash_HmacEnd(&hState, bytes, stream);
        stream = &stream[digestSize];
    }
    // Masking in the KDF is disabled. If the calling function wants something
    // less than even number of bytes, then the caller should do the masking
    // because there is no universal way to do it here
    if(counterInOut != NULL)
        *counterInOut = counter;
    return generated;
}

//*** CryptoKdf_KDFe()
// This function implements KDFe() as defined in TPM specification part 1.
//
// This function returns the number of bytes generated which may be zero.
//
// The 'Z' and 'keyStream' pointers are not allowed to be NULL. The other
// pointer values may be NULL. The value of 'sizeInBits' must be no larger
// than (2^18)-1 = 256K bits (32385 bytes).
// Any error in the processing of this command is considered fatal.
//  Return Type: UINT16
//     0            hash algorithm is not supported or is TPM_ALG_NULL
//    > 0           the number of bytes in the 'keyStream' buffer
//
#if ! USE_OPENSSL_FUNCTIONS_SSKDF		// libtpms added
LIB_EXPORT UINT16 CryptoKdf_KDFe(
    TPM_ALG_ID   hashAlg,     // IN: hash algorithm used in HMAC
    TPM2B*       Z,           // IN: Z
    const TPM2B* label,       // IN: a label value for the KDF
    TPM2B*       partyUInfo,  // IN: PartyUInfo
    TPM2B*       partyVInfo,  // IN: PartyVInfo
    UINT32       sizeInBits,  // IN: size of generated key in bits
    BYTE*        keyStream    // OUT: key buffer
)
{
    HASH_STATE hashState;
    PHASH_DEF  hashDef = CryptoHash_GetHashDef(hashAlg);

    UINT32     counter = 0;  // counter value
    UINT16     hLen;
    BYTE*      stream = keyStream;
    INT16      bytes;  // number of bytes to generate

    pAssert_ZERO(
        keyStream != NULL && Z != NULL && ((sizeInBits + 7) / 8) < INT16_MAX);
    //
    hLen  = hashDef->digestSize;
    bytes = (INT16)((sizeInBits + 7) / 8);
    if(hashAlg == TPM_ALG_NULL || bytes == 0)
        return 0;

    // Generate required bytes
    //The inner loop of that KDF uses:
    //  Hash[i] := H(counter | Z | OtherInfo) (5)
    // Where:
    //  Hash[i]         the hash generated on the i-th iteration of the loop.
    //  H()             an approved hash function
    //  counter         a 32-bit counter that is initialized to 1 and incremented
    //                  on each iteration
    //  Z               the X coordinate of the product of a public ECC key and a
    //                  different private ECC key.
    //  OtherInfo       a collection of qualifying data for the KDF defined below.
    //  In this specification, OtherInfo will be constructed by:
    //      OtherInfo := Use | PartyUInfo  | PartyVInfo
    for(; bytes > 0; stream = &stream[hLen], bytes = bytes - hLen)
    {
        if(bytes < hLen)
            hLen = bytes;
        counter++;
        // Do the hash
        CryptoHash_HashStart(&hashState, hashAlg);
        // Add counter
        CryptoCommon_DigestUpdateInt(&hashState, 4, counter);

        // Add Z
        if(Z != NULL)
            CryptoCommon_DigestUpdate2B(&hashState, Z);
        // Add label
        if(label != NULL)
            CryptoCommon_DigestUpdate2B(&hashState, label);

        // NIST.SP.800-56Cr2.pdf section 4.1 states that no NULL
        // character is required here.
        // Note, this is different from KDFa which is specified in
        // NIST.SP.800-108r1.pdf section 4 (a NULL character is required
        // for that case).

        // Add PartyUInfo
        if(partyUInfo != NULL)
            CryptoCommon_DigestUpdate2B(&hashState, partyUInfo);

        // Add PartyVInfo
        if(partyVInfo != NULL)
            CryptoCommon_DigestUpdate2B(&hashState, partyVInfo);

        // Compute Hash. hLen was changed to be the smaller of bytes or hLen
        // at the start of each iteration.
        CryptoHash_HashEnd(&hashState, hLen, stream);
    }

    // Mask off bits if the required bits is not a multiple of byte size
    if((sizeInBits % 8) != 0)
        keyStream[0] &= ((1 << (sizeInBits % 8)) - 1);

    return (UINT16)((sizeInBits + 7) / 8);
}

#else // USE_OPENSSL_FUNCTIONS_SSKDF
LIB_EXPORT UINT16 CryptoKdf_KDFe(TPM_ALG_ID   hashAlg,  // IN: hash algorithm used in HMAC
			    TPM2B*       Z,        // IN: Z
			    const TPM2B* label,    // IN: a label value for the KDF
			    TPM2B*       partyUInfo,  // IN: PartyUInfo
			    TPM2B*       partyVInfo,  // IN: PartyVInfo
			    UINT32       sizeInBits,  // IN: size of generated key in bits
			    BYTE*        keyStream    // OUT: key buffer
			    )
{
    return OSSLCryptoKdf_KDFe(hashAlg, Z, label, partyUInfo, partyVInfo,
                              sizeInBits, keyStream);
}
#endif //  USE_OPENSSL_FUNCTIONS_SSKDF
