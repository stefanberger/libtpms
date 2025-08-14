
#include "CryptRsaLib.h"
#include <private/Tpm.h>
#include <tpm_public/GpMacros.h>

//** Internal Functions

//*** TpmRsaUtil_RsaInitializeExponent()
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
    ExtMath_Initialize_Int(Z->D, MAX_RSA_KEY_BITS);
    const uint16_t sz = 2;
#endif

    for(int i = 0; i < sz; i++)
    {
        bn[i] = (Crypt_Int*)&(Z->entries[i]);	// NOLINT(clang-analyzer-security.ArrayBound) libtpms: false positive
        ExtMath_Initialize_Int(bn[i], MAX_RSA_KEY_BITS / 2);
    }
    return Z;
}

//*** TpmRsaUtil_MakePgreaterThanQ()
// This function swaps the pointers for P and Q if Q happens to be larger than P.
void TpmRsaUtil_MakePgreaterThanQ(privateExponent* Z)
{
    if(ExtMath_UnsignedCmp(Z->P, Z->Q) < 0)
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
    const UINT16 primeSize = (UINT16)BITS_TO_BYTES(ExtMath_MostSigBitNum(Z->P));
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
        GOTO_ERROR_UNLESS(ExtMath_IntToBytes(
            (Crypt_Int*)&Z->entries[i], &packed->t.buffer[primeSize * i], &pS));
        GOTO_ERROR_UNLESS(pS == primeSize);
    }

#if !CRT_FORMAT_RSA
    pS = primeSize * 2;
    GOTO_ERROR_UNLESS(
        ExtMath_IntToBytes(Z->D, &packed->t.buffer[primeSize * sz], &pS));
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
            ExtMath_IntFromBytes(bn[i], &b->t.buffer[primeSize * i], primeSize)
            != NULL);
    }

#if !CRT_FORMAT_RSA
    GOTO_ERROR_UNLESS(
        ExtMath_IntFromBytes(Z->D, &b->t.buffer[primeSize * sz], primeSize * 2)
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
    pOK = ExtMath_SubtractWord(pT, Z->P, 1);
    pOK = pOK && ExtMath_ModInverse(Z->dP, pubExp, pT);
    //dQ = (1/e) mod (q-1)
    qOK = ExtMath_SubtractWord(pT, Z->Q, 1);
    qOK = qOK && ExtMath_ModInverse(Z->dQ, pubExp, pT);
    // qInv = (1/q) mod p
    if(pOK && qOK)
        pOK = qOK = ExtMath_ModInverse(Z->qInv, Z->Q, Z->P);

    NOT_REFERENCED(pubMod);
#else
    CRYPT_RSA_VAR(bnPhi);

    // Compute Phi = (p - 1)(q - 1) = pq - p - q + 1 = n - p - q + 1
    pOK = ExtMath_Copy(bnPhi, pubMod);
    pOK = pOK && ExtMath_Subtract(bnPhi, bnPhi, Z->P);
    pOK = pOK && ExtMath_Subtract(bnPhi, bnPhi, Z->Q);
    pOK = pOK && ExtMath_AddWord(bnPhi, bnPhi, 1);
    // Compute the multiplicative inverse d = 1/e mod Phi
    pOK = pOK && ExtMath_ModInverse(Z->D, pubExp, bnPhi);
    qOK = pOK;
#endif

    if(!pOK)
        ExtMath_SetWord(Z->P, 0);
    if(!qOK)
        ExtMath_SetWord(Z->Q, 0);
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
    GOTO_ERROR_UNLESS(ExtMath_ModExp(M1, inOut, Z->dP, Z->P));
    // TPM_DEBUG_PRINT_BIGNUM("M1", M1);
    // m2 = c^dQ mod q note: m2 < q < p
    GOTO_ERROR_UNLESS(ExtMath_ModExp(M2, inOut, Z->dQ, Z->Q));
    // TPM_DEBUG_PRINT_BIGNUM("M2", M2);
    // we want to compute h = qInv * (m1 - m2) mod p
    // but we don't know m1-m2 is positive.
    // so compute qInv * (m1 + P - m2) mod P instead.
    // because Q < P we know m2 < P
    // so H = P-M2 >= 0
    GOTO_ERROR_UNLESS(ExtMath_Subtract(H, Z->P, M2));
    // TPM_DEBUG_PRINT_BIGNUM("H = P-M2", H);
    // H = P-M2
    // H = H + M1;  H = P - M2 + M1, which (mod p) = m1-m2 mod p
    GOTO_ERROR_UNLESS(ExtMath_Add(H, H, M1));
    // TPM_DEBUG_PRINT_BIGNUM("H = P-M2+M1", H);
    // H = H * qInv mod P; H = [qInv * (M1 + P - M2)] mod P
    // TPM_DEBUG_PRINT_BIGNUM("qInv:", Z->qInv);
    // TPM_DEBUG_PRINT_BIGNUM("P:", Z->P);
    GOTO_ERROR_UNLESS(ExtMath_ModMult(H, H, Z->qInv, Z->P));
    // TPM_DEBUG_PRINT_BIGNUM("H = H * qInv mod P", H);
    // m = m2 + h * q
    GOTO_ERROR_UNLESS(ExtMath_Multiply(M, H, Z->Q));
    // TPM_DEBUG_PRINT_BIGNUM("M = H * q", M);
    // inOut = M2 + M
    GOTO_ERROR_UNLESS(ExtMath_Add(inOut, M2, M));
    // TPM_DEBUG_PRINT_BIGNUM("result = M2 + H * q", inOut);

    NOT_REFERENCED(N);
#else
    GOTO_ERROR_UNLESS(ExtMath_ModExp(inOut, inOut, Z->D, N));
#endif

    return TRUE;

Error:
    return FALSE;
}
