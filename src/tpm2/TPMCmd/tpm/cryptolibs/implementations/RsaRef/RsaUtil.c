// SPDX-License-Identifier: BSD-2-Clause

#include "CryptRsaLib.h"
#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

//** Internal Functions

#if 0						// libtpms added
#if ENABLE_RSA_KEY_LRU_LOAD_CACHE
#  ifndef TPM_ALG_SHA256
#    error RSA LRU cache requires SHA256 being enabled
#  endif

// Naive cache lookup on the simple hash of P|E|N could fail in the extremely
// unlikely case of a hash collision. In such a case, Q & D would be incorrect.
// Since I can't guarantee that will happen to fail in a cryptographically
// secure way, the safe option is to burn more storage space to store the entire
// P|E|N triplet as the cache key.  P is already in the cached exponent and
// doesn't need to be stored again.  To save space and comparison time, we only
// cache keys where E is the usual public exponent 65537.  Everything else is
// treated as a cache miss. This leaves storing N for each entry - which for
// RSA2k is 256 bytes vs. a 32-byte hash.  This can be improved back into
// using a hash by checking the resulting match to ensure P*Q == N.  Since
// multiplication is hardware accelerated, we need only hash N and check the
// resulting multiplication.
// So the search algorithm is:
// 1. Is E == 65537?  If not, return FALSE
// 2. Hash N
// 3. Is N in the Cache? if not, return FALSE
// 4. Check P in the cached result matches the given P
// 5. Check P*Q = given N.
// 6. If both checks pass, load pExp with cache entry
// 7. refresh LRU timestamps.
//
// The storage algorithm is:
// 1. Check E = 65537.  Fail if not
// 2. Determine if entry in cache, if so refresh timestamp
// 3. Else, replace oldest entry with new entry

typedef struct _PrivateExponentLruCacheEntry
{
    BOOL used;  // chosen to be zero on initialization = unused.
                // this is used  so scanning the LRU list and eliminating
                // used slots isn't required to find an empty slot.
    BYTE sha256[SHA256_DIGEST_SIZE];
#  if CRT_FORMAT_RSA
    ci_prime_t
        exponentValueEntries[5];  // The buffers for P, Q, dP, dQ, qInv in that order.
                                  // P is always greater than Q.
#  else
    ci_prime_t exponentValueEntries[2];  // The buffers for P, Q in that order.
                                         // P is always greater than Q.
    ci_rsa_t exponentValueDEntry;        // D
#  endif
} PrivateExponentLruCacheEntry;

// The size of the exponent value entries in the cache must match that in the privateExponent structure.
MUST_BE(SIZEOF_MEMBER(PrivateExponentLruCacheEntry, exponentValueEntries)
        == SIZEOF_MEMBER(privateExponent, entries));

#  if defined(_M_ARM) || defined(__arm__)
// these don't need to be asserted - they vary by CRT option, but are
// here for info to help estimate the size of the entire cache for memory
// planning assuming RSA2k and not CRT format.
// C_ASSERT(SIZEOF_MEMBER(PrivateExponentLruCacheEntry, used) == 4);
// C_ASSERT(SIZEOF_MEMBER(PrivateExponentLruCacheEntry, sha256) == 32);
// C_ASSERT(sizeof(ci_prime_t) == 204);
// #if CRT_FORMAT_RSA
// C_ASSERT(SIZEOF_MEMBER(PrivateExponentLruCacheEntry, exponentValueEntries) == 1020);
// C_ASSERT(sizeof(PrivateExponentLruCacheEntry) == (1020+32+4));
// #else
// C_ASSERT(sizeof(ci_rsa_t) == 396);
// C_ASSERT(SIZEOF_MEMBER(PrivateExponentLruCacheEntry, exponentValueEntries) == 408);
// C_ASSERT(sizeof(PrivateExponentLruCacheEntry) == (408+396+32+4));
// #endif
#  endif

// the cache consists of storage for the entries, and
// a separate array listing the LRU order of items.
// This object uses the concept of "SlotNumbers".  A SlotNumber is
// a 1-based index into the entries array, where 0 indicates None.
// LruList contains the SlotNumber of items in the entries array in LRU order.
// 0 in the LruList indicates an unused slot. (chosen to simplify initialization)
// The oldest item is at the BEGINNING of the list.
// The newest item is at the END of LruList (i.e. the last non-zero item.)
typedef struct _PrivateExponentLruCache
{
    PrivateExponentLruCacheEntry entries
        [RSA_KEY_LRU_LOAD_CACHE_SIZE];  // ~10560 (CRT) / 8400 (non-CRT) based on options (see comment above)
    size_t lruList[RSA_KEY_LRU_LOAD_CACHE_SIZE];
    size_t entryCount;  // how many items in the lruList are active.
} PrivateExponentLruCache;

PrivateExponentLruCache rsa_load_cache = {0};

// functions that operate on rsa_load_cache
// only present if ENABLE_RSA_KEY_LRU_LOAD_CACHE
static size_t Lru_IndexToSlot(size_t index)
{
    return index + 1;
}

static size_t Lru_SlotToIndex(size_t slot)
{
    return slot - 1;
}

static PrivateExponentLruCacheEntry* Lru_GetSlotPointer(size_t currentSlot)
{
    pAssert_NULL(currentSlot >= 1 && currentSlot <= RSA_KEY_LRU_LOAD_CACHE_SIZE);
    size_t currentIndex = Lru_SlotToIndex(currentSlot);
    return &rsa_load_cache.entries[currentIndex];
}

// add entry to end of LRU array, expects given slot to be empty.
static void Lru_InsertInSlot(size_t           currentSlot,
                             privateExponent* pExp,   // In:
                             BYTE*            pHash,  // IN
                             size_t           hashSize)         // IN
{
    if(currentSlot == 0 || currentSlot > RSA_KEY_LRU_LOAD_CACHE_SIZE
       || hashSize != sizeof(rsa_load_cache.entries[0].sha256)
       || rsa_load_cache.entryCount >= RSA_KEY_LRU_LOAD_CACHE_SIZE
       || rsa_load_cache.entries[Lru_SlotToIndex(currentSlot)].used)
    {
        FAIL_VOID(FATAL_ERROR_INTERNAL);
    }

    PrivateExponentLruCacheEntry* pEntry = Lru_GetSlotPointer(currentSlot);
    MemoryCopy(pEntry->sha256, pHash, (int)hashSize);
    MemoryCopy(&(pEntry->exponentValueEntries), pExp->entries, sizeof(pExp->entries));
#  if !CRT_FORMAT_RSA
    MemoryCopy(&(pEntry->exponentValueDEntry), pExp->D, sizeof(pExp->dEntry));
#  endif
    pEntry->used                                      = TRUE;
    rsa_load_cache.lruList[rsa_load_cache.entryCount] = currentSlot;
    rsa_load_cache.entryCount++;
}

// add entry to end of LRU array, expects there is an (unknown) empty slot
static void Lru_AddCacheEntry(privateExponent* pExp,   // In:
                              BYTE*            pHash,  // IN
                              size_t           hashSize)         // IN
{
    // find an empty slot.
    size_t emptyIndex = 0;
    while(emptyIndex < RSA_KEY_LRU_LOAD_CACHE_SIZE
          && rsa_load_cache.entries[emptyIndex].used)
    {
        emptyIndex++;
    }
    size_t currentSlot = Lru_IndexToSlot(emptyIndex);
    Lru_InsertInSlot(currentSlot, pExp, pHash, hashSize);
}

// this is a "private" Lru_ function - it is intended to be used by the other Lru functions
// and doesn't leave the cache in a fully consistent state. (doesn't set the used information
// in the slots) - because the caller may have plans for that already.
static void Lru_RemoveFromLruList(size_t currentSlot)
{
    // compact currentSlot out of the LruList array
    size_t dest = 0;  // where storing
    size_t src  = 0;  // where reading
    while(src < RSA_KEY_LRU_LOAD_CACHE_SIZE && rsa_load_cache.lruList[src] != 0)
    {
        if(rsa_load_cache.lruList[src] != currentSlot)
        {
            rsa_load_cache.lruList[dest] = rsa_load_cache.lruList[src];
            dest++;
        }
        src++;
    }
    // dest should land on the last entry.  failing that we had duplicates
    // in the array or didn't find what we expected.
    if(dest >= RSA_KEY_LRU_LOAD_CACHE_SIZE || dest != (rsa_load_cache.entryCount - 1))
    {
        FAIL_VOID(FATAL_ERROR_INTERNAL);
    }
    rsa_load_cache.entryCount--;
}

// Reorders the LRU list to move the given slot to the end of the list,
// since it is the most recently used.
static void Lru_FreshenSlot(size_t currentSlot)
{
    PrivateExponentLruCacheEntry* pCurrentEntry = Lru_GetSlotPointer(currentSlot);
    if(pCurrentEntry == NULL)
    {
        // should already be in failure mode.
        FAIL_VOID(FATAL_ERROR_INTERNAL);
    }
    if(pCurrentEntry->used != TRUE)
    {
        FAIL_VOID(FATAL_ERROR_INTERNAL);
    }
    Lru_RemoveFromLruList(currentSlot);
    rsa_load_cache.lruList[rsa_load_cache.entryCount] = currentSlot;
    rsa_load_cache.entryCount++;
}

static size_t Lru_EvictOldest()
{
    // oldest is, by construction, the slot in the beginning of lruList
    pAssert_ZERO(rsa_load_cache.entryCount >= 1
                 && rsa_load_cache.entryCount <= RSA_KEY_LRU_LOAD_CACHE_SIZE);
    size_t                        currentSlot   = rsa_load_cache.lruList[0];
    PrivateExponentLruCacheEntry* pCurrentEntry = Lru_GetSlotPointer(currentSlot);
    MemorySet(
        pCurrentEntry, 0, sizeof(*pCurrentEntry));  // zeroize potential key material
    pCurrentEntry->used = FALSE;
    Lru_RemoveFromLruList(currentSlot);
    return currentSlot;
}

static size_t Lru_FindCacheEntry(BYTE*  pHash,     // IN
                                 size_t hashSize)  // IN
{
    // nothing for it, except to do a linear search
    pAssert_ZERO(hashSize == sizeof(rsa_load_cache.entries[0].sha256));
    for(size_t index = 0; index < RSA_KEY_LRU_LOAD_CACHE_SIZE; index++)
    {
        if(rsa_load_cache.entries[index].used
           && MemoryEqual(rsa_load_cache.entries[index].sha256,
                          pHash,
                          sizeof(rsa_load_cache.entries[0].sha256)))
        {
            return Lru_IndexToSlot(index);
        }
    }
    return 0;
}

#endif

// cache the given privateExponent structure in the RSA cache
// unless the public exponent is non-standard.
// returns TRUE if cache is updated.
// returns FALSE in 3 cases:
// 1. non-default public exponent
// 2. cache compiler option not enabled
// 3. internal error (triggers failure mode in this case)
BOOL TpmRsaUtil_StorePrivateExponentInCache(
    Crypt_Int*       E,  // IN: the public exponent
    Crypt_Int*       N,  // IN: the public modulus
    privateExponent* Z   // IN: privateExponent.entries
)
{
#if ENABLE_RSA_KEY_LRU_LOAD_CACHE
    if(!CryptoMath_IsEqualWord(E, RSA_DEFAULT_PUBLIC_EXPONENT))
    {
        return FALSE;  // ignore it.
                       //<------ early exit
    }
    BYTE   hashOfN[SHA256_DIGEST_SIZE] = {0};

    UINT16 hashresult                  = CryptoCommon_HashBlock(TPM_ALG_SHA256,
                                               BnGetSizeBytes((bigConst)N),
                                               BnGetArrayAsBytes((bigConst)N),
                                               sizeof(hashOfN),
                                               hashOfN);
    if(hashresult != sizeof(hashOfN))  // hash failure
    {
        FAIL_BOOL(FATAL_ERROR_INTERNAL);
        //<------ early exit
    }

    size_t currentSlot = Lru_FindCacheEntry(hashOfN, sizeof(hashOfN));
    if(currentSlot == 0)  // given N is not in the array, add it.
    {
        if(rsa_load_cache.entryCount < RSA_KEY_LRU_LOAD_CACHE_SIZE)
        {
            // add entry to end of array (most recently used.)
            Lru_AddCacheEntry(Z, hashOfN, sizeof(hashOfN));
        }
        else
        {
            // evict the oldest item, adjust the LRU List and return the free slot number
            currentSlot = Lru_EvictOldest();
            Lru_InsertInSlot(currentSlot, Z, hashOfN, sizeof(hashOfN));
        }
    }
    else
    {
        Lru_FreshenSlot(currentSlot);
    }

    return TRUE;
#else
    (void)(E);
    (void)(N);
    (void)(Z);
    return FALSE;
#endif
}

// Search the LRU key cache to see if the given RSA key has already calculated
// a private exponent structure.  Returns TRUE if found.
// FALSE can indicate a miss, or an internal error leading to FAILURE mode.
BOOL TpmRsaUtil_LoadPrivateExponentFromCache(Crypt_Int* E,  // IN: the public exponent
                                             Crypt_Int* N,  // IN: the public modulus
                                             privateExponent* Z  // OUT:
)
{
#if ENABLE_RSA_KEY_LRU_LOAD_CACHE
    if(!CryptoMath_IsEqualWord(E, RSA_DEFAULT_PUBLIC_EXPONENT))
    {
        return FALSE;  // ignore it.
                       //<------ early exit
    }
    BYTE   hashOfN[SHA256_DIGEST_SIZE] = {0};

    UINT16 hashresult                  = CryptoCommon_HashBlock(TPM_ALG_SHA256,
                                               BnGetSizeBytes((bigConst)N),
                                               BnGetArrayAsBytes((bigConst)N),
                                               sizeof(hashOfN),
                                               hashOfN);
    if(hashresult != sizeof(hashOfN))  // hash failure
    {
        FAIL_BOOL(FATAL_ERROR_INTERNAL);
        //<------ early exit
    }

    size_t currentSlot = Lru_FindCacheEntry(hashOfN, sizeof(hashOfN));
    if(currentSlot != 0)
    {
        // Check to make sure slot is a true match by checking that
        // 1) Z->P == pEntry->exponentValueEntries[0] or pEntry->exponentValueEntries[1]
        //    We haven't made Z->P the larger value yet, so it could be either.
        // 2) P*Q == N
        PrivateExponentLruCacheEntry* pEntry = Lru_GetSlotPointer(currentSlot);
        if(CryptoMath_UnsignedCmp(Z->P, (Crypt_Int*)&pEntry->exponentValueEntries[0])
               == 0
           || CryptoMath_UnsignedCmp(Z->P,
                                     (Crypt_Int*)&pEntry->exponentValueEntries[1])
                  == 0)
        {
            CRYPT_RSA_VAR(TestN);
            VERIFY_CRYPTO_BOOL(
                CryptoMath_Multiply(TestN,
                                    (Crypt_Int*)&pEntry->exponentValueEntries[0],
                                    (Crypt_Int*)&pEntry->exponentValueEntries[1]));
            if(CryptoMath_UnsignedCmp(N, TestN) == 0)
            {
                // Cache hit, copy out the data.
                MemoryCopy(Z->entries,
                           &pEntry->exponentValueEntries,
                           sizeof(pEntry->exponentValueEntries));
#  if !CRT_FORMAT_RSA
                MemoryCopy(Z->D,
                           &pEntry->exponentValueDEntry,
                           sizeof(pEntry->exponentValueDEntry));
#  endif
                Lru_FreshenSlot(currentSlot);
                return TRUE;
            }
        }
    }
    return FALSE;  // cache miss.
#else
    (void)(E);
    (void)(N);
    (void)(Z);
    return FALSE;
#endif
}
#endif					// libtpms added

//*** TpmRsaUtil_InitializeExponent()
// This function initializes the bignum data structure that holds the private
// exponent. This function returns the pointer to the private exponent value so that
// it can be used in an initializer for a data declaration.

privateExponent* TpmRsaUtil_InitializeExponent(privateExponent* Z)
{
    // verify privateExponent packing matches the usage of the bn pointer as an
    // array in below function
    MUST_BE(offsetof(privateExponent, Q) == SIZEOF_MEMBER(privateExponent, P));

    Crypt_Int** bn = (Crypt_Int**)&Z->P;

#if CRT_FORMAT_RSA
    const uint16_t sz = 5;
#else
    Z->D = (Crypt_Int*)&Z->dEntry;
    CryptoMath_Initialize_Int(Z->D, MAX_RSA_KEY_BITS);
    const uint16_t sz = 2;
#endif

    for(int i = 0; i < sz; i++)
    {
        bn[i] = (Crypt_Int*)&(Z->entries[i]);	// NOLINT(clang-analyzer-security.ArrayBound) libtpms: false positive
        CryptoMath_Initialize_Int(bn[i], MAX_RSA_KEY_BITS / 2);
    }
    return Z;
}

//*** TpmRsaUtil_MakePgreaterThanQ()
// This function swaps the pointers for P and Q if Q happens to be larger than P.
void TpmRsaUtil_MakePgreaterThanQ(privateExponent* Z)
{
    if(CryptoMath_UnsignedCmp(Z->P, Z->Q) < 0)
    {
        Crypt_Int* bnT = Z->P;
        Z->P           = Z->Q;
        Z->Q           = bnT;
    }
}

#if 0					// 	libtpms added
//*** TpmRsaUtil_PackExponent()
// In this form, the size field contains the overall size of the packed data.
// depending on CRT_FORMAT_RSA, the buffer contains one of the following:
// CRT_FORMAT_RSA     Buffer
//      YES           5 equal sized values in P, Q, dP, dQ, qInv order
//                    For example, if a key has a 2Kb public key, then
//                    the packed private key will contain 5, 1Kb values.
//      NO            3 values: P, Q, D.  Note that D (the private exponent)
//                    is not necessarily prime and takes up two slots, so the
//                    total size is 4*primeSize.
//
// This form makes it relatively easy to load and save the values without changing
// the normal unmarshaling to do anything more than allow a larger TPM2B for the
// private key. Also, when exporting the value, all that is needed is to change the
// size field of the private key in order to save just the P value.
//  Return Type: BOOL
//      TRUE(1)     success
//      FALSE(0)    failure         // The data is too big to fit
BOOL TpmRsaUtil_PackExponent(TPM2B_PRIVATE_KEY_RSA* packed, privateExponent* Z)
{
    const UINT16 primeSize = (UINT16)BITS_TO_BYTES(CryptoMath_MostSigBitNum(Z->P));
    MUST_BE(RSA_PRIVATE_SIZE <= sizeof(packed->t.buffer));
    VERIFY_CRYPTO_BOOL(primeSize <= RSA_MAX_PRIME);
    UINT16 pS = primeSize;

#if CRT_FORMAT_RSA
    // P, Q, dP, dQ and qInv.
    packed->t.size    = (primeSize * 5) | RSA_prime_flag | RSA_CRT_flag;
    const uint16_t sz = 5;
#else
    // P, Q and D.
    // The size of D is twice as P.
    packed->t.size    = (primeSize * 4) | RSA_prime_flag;
    const uint16_t sz = 2;
#endif

    for(int i = 0; i < sz; i++)
    {
        GOTO_ERROR_UNLESS(CryptoMath_IntToBytes(
            (Crypt_Int*)&Z->entries[i], &packed->t.buffer[primeSize * i], &pS));
        GOTO_ERROR_UNLESS(pS == primeSize);
    }

#if !CRT_FORMAT_RSA
    pS = primeSize * 2;
    GOTO_ERROR_UNLESS(
        CryptoMath_IntToBytes(Z->D, &packed->t.buffer[primeSize * sz], &pS));
    GOTO_ERROR_UNLESS(pS == primeSize * 2);
#endif

    return TRUE;
Error:
    return FALSE;
}

//*** TpmRsaUtil_UnpackExponent()
// This function unpacks the private exponent from its TPM2B form into its bignum
// form.
//  Return Type: BOOL
//      TRUE(1)         success
//      FALSE(0)        TPM2B is not the correct size
BOOL TpmRsaUtil_UnpackExponent(TPM2B_PRIVATE_KEY_RSA* b, privateExponent* Z)
{
    GOTO_ERROR_UNLESS(b->t.size & RSA_prime_flag);

    UINT16      primeSize = b->t.size & ~(RSA_prime_flag | RSA_CRT_flag);
    Crypt_Int** bn        = &Z->P;

    TpmRsaUtil_InitializeExponent(Z);

#if CRT_FORMAT_RSA
    GOTO_ERROR_UNLESS((b->t.size & RSA_CRT_flag) != 0);

    // P, Q, dP, dQ and qInv.
    const uint16_t divisor = 5;
    const uint16_t sz      = 5;
#else
    GOTO_ERROR_UNLESS((b->t.size & RSA_CRT_flag) == 0);

    // P, Q and D.
    // The size of D is twice as P.
    const uint16_t divisor = 4;
    const uint16_t sz      = 2;
#endif

    GOTO_ERROR_UNLESS((primeSize % divisor) == 0);
    primeSize /= divisor;

    for(int i = 0; i < sz; i++)
    {
        GOTO_ERROR_UNLESS(
            CryptoMath_IntFromBytes(bn[i], &b->t.buffer[primeSize * i], primeSize)
            != NULL);
    }

#if !CRT_FORMAT_RSA
    GOTO_ERROR_UNLESS(
        CryptoMath_IntFromBytes(Z->D, &b->t.buffer[primeSize * sz], primeSize * 2)
        != NULL);
#endif

    TpmRsaUtil_MakePgreaterThanQ(Z);
    return TRUE;
Error:
    return FALSE;
}
#endif					// libtpms added

//*** TpmRsaUtil_ComputePrivateExponent()
// This function computes the private exponent from the primes.
//  Return Type: BOOL
//      TRUE(1)         success
//      FALSE(0)        failure
BOOL TpmRsaUtil_ComputePrivateExponent(
    Crypt_Int*       pubExp,  // IN: the public exponent
    Crypt_Int*       pubMod,  // IN: the public modulus
    privateExponent* Z        // IN/OUT: on input, has primes P and Q.
                              // On output:
                              //   CRT has P, Q, dP, dQ, and pInv
                              //   non-CRT has P, Q and D
)
{
    BOOL pOK;
    BOOL qOK;

    // make p the larger value so that m2 is always less than p
    TpmRsaUtil_MakePgreaterThanQ(Z);

#if CRT_FORMAT_RSA
    CRYPT_PRIME_VAR(pT);

    //dP = (1/e) mod (p-1)
    pOK = CryptoMath_SubtractWord(pT, Z->P, 1);
    pOK = pOK && CryptoMath_ModInverse(Z->dP, pubExp, pT);
    //dQ = (1/e) mod (q-1)
    qOK = CryptoMath_SubtractWord(pT, Z->Q, 1);
    qOK = qOK && CryptoMath_ModInverse(Z->dQ, pubExp, pT);
    // qInv = (1/q) mod p
    if(pOK && qOK)
        pOK = qOK = CryptoMath_ModInverse(Z->qInv, Z->Q, Z->P);

    NOT_REFERENCED(pubMod);
#else
    CRYPT_RSA_VAR(bnPhi);

    // Compute Phi = (p - 1)(q - 1) = pq - p - q + 1 = n - p - q + 1
    pOK = CryptoMath_Copy(bnPhi, pubMod);
    pOK = pOK && CryptoMath_Subtract(bnPhi, bnPhi, Z->P);
    pOK = pOK && CryptoMath_Subtract(bnPhi, bnPhi, Z->Q);
    pOK = pOK && CryptoMath_AddWord(bnPhi, bnPhi, 1);
    // Compute the multiplicative inverse d = 1/e mod Phi
    pOK = pOK && CryptoMath_ModInverse(Z->D, pubExp, bnPhi);
    qOK = pOK;
#endif

    if(!pOK)
        CryptoMath_SetWord(Z->P, 0);
    if(!qOK)
        CryptoMath_SetWord(Z->Q, 0);
    return pOK && qOK;
}

//*** TpmRsaUtil_PrivateKeyOp()
// This function is called to do the exponentiation with the private key. Compile
// options allow use of the simple (but slow) private exponent, or the more complex
// but faster CRT method.
//  Return Type: BOOL
//      TRUE(1)         success
//      FALSE(0)        failure
BOOL TpmRsaUtil_PrivateKeyOp(Crypt_Int* inOut,   // IN/OUT: number to be exponentiated
                             Crypt_Int* N,       // IN: public modulus
                             privateExponent* Z  // IN: private exponent
)
{
#if CRT_FORMAT_RSA
    CRYPT_RSA_VAR(M1);
    CRYPT_RSA_VAR(M2);
    CRYPT_RSA_VAR(M);
    CRYPT_RSA_VAR(H);

    // TPM_DEBUG_PRINT_BIGNUM("Z-P:", Z->P);
    // TPM_DEBUG_PRINT_BIGNUM("Z-Q:", Z->Q);
    TpmRsaUtil_MakePgreaterThanQ(Z);

    // m1 = c^dP mod p note: m1 < p
    GOTO_ERROR_UNLESS(CryptoMath_ModExp(M1, inOut, Z->dP, Z->P));
    // TPM_DEBUG_PRINT_BIGNUM("M1", M1);
    // m2 = c^dQ mod q note: m2 < q < p
    GOTO_ERROR_UNLESS(CryptoMath_ModExp(M2, inOut, Z->dQ, Z->Q));
    // TPM_DEBUG_PRINT_BIGNUM("M2", M2);
    // we want to compute h = qInv * (m1 - m2) mod p
    // but we don't know m1-m2 is positive.
    // so compute qInv * (m1 + P - m2) mod P instead.
    // because Q < P we know m2 < P
    // so H = P-M2 >= 0
    GOTO_ERROR_UNLESS(CryptoMath_Subtract(H, Z->P, M2));
    // TPM_DEBUG_PRINT_BIGNUM("H = P-M2", H);
    // H = P-M2
    // H = H + M1;  H = P - M2 + M1, which (mod p) = m1-m2 mod p
    GOTO_ERROR_UNLESS(CryptoMath_Add(H, H, M1));
    // TPM_DEBUG_PRINT_BIGNUM("H = P-M2+M1", H);
    // H = H * qInv mod P; H = [qInv * (M1 + P - M2)] mod P
    // TPM_DEBUG_PRINT_BIGNUM("qInv:", Z->qInv);
    // TPM_DEBUG_PRINT_BIGNUM("P:", Z->P);
    GOTO_ERROR_UNLESS(CryptoMath_ModMult(H, H, Z->qInv, Z->P));
    // TPM_DEBUG_PRINT_BIGNUM("H = H * qInv mod P", H);
    // m = m2 + h * q
    GOTO_ERROR_UNLESS(CryptoMath_Multiply(M, H, Z->Q));
    // TPM_DEBUG_PRINT_BIGNUM("M = H * q", M);
    // inOut = M2 + M
    GOTO_ERROR_UNLESS(CryptoMath_Add(inOut, M2, M));
    // TPM_DEBUG_PRINT_BIGNUM("result = M2 + H * q", inOut);

    NOT_REFERENCED(N);
#else
    GOTO_ERROR_UNLESS(CryptoMath_ModExp(inOut, inOut, Z->D, N));
#endif

    return TRUE;

Error:
    return FALSE;
}
