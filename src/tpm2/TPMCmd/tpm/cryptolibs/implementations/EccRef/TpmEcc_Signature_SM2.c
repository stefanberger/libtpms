// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "private/TpmEcc_Util_fp.h"
#include "private/CryptEccMain_fp.h"
#include "private/CryptEcc.h"
#include "private/TpmEcc_Signature_SM2_fp.h"
#include "private/TpmMath_Debug_fp.h"

#include <openssl/crypto.h>  // libtpms added

#if ALG_ECC && ALG_SM2

//*** TpmEcc_SignEcSm2()
// This function signs a digest using the method defined in SM2 Part 2. The method
// in the standard will add a header to the message to be signed that is a hash of
// the values that define the key. This then hashed with the message to produce a
// digest ('e'). This function signs 'e'.
//  Return Type: TPM_RC
//      TPM_RC_VALUE         bad curve
TPM_RC TpmEcc_SignEcSm2(Crypt_Int* bnR,  // OUT: 'r' component of the signature
                        Crypt_Int* bnS,  // OUT: 's' component of the signature
                        const Crypt_EccCurve* E,    // IN: the curve used in signing
                        Crypt_Int*            bnD,  // IN: the private key
                        const TPM2B_DIGEST*   digest,  // IN: the digest to sign
                        RAND_STATE* rand  // IN: random number generator (mostly for
                                          //     debug)
)
{
    CRYPT_INT_MAX_INITIALIZED(bnE, digest);  // Don't know how big digest might be
    CRYPT_ECC_NUM(bnN);
    CRYPT_ECC_NUM(bnK);
    CRYPT_ECC_NUM(bnT);  // temp
    CRYPT_POINT_VAR(Q1);
    const Crypt_Int* order =
        (E != NULL) ? CryptoMath_CurveGetOrder(CryptoMath_CurveGetCurveId(E)) : NULL;

// libtpms added begin
    UINT32                    orderBits = CryptoMath_SizeInBits(order);
    BOOL                      atByteBoundary = (orderBits & 7) == 0;
    CRYPT_ECC_NUM(bnK1);
    if (!E)
	return TPM_RC_VALUE;
// libtpms added end

//
#  ifdef _SM2_SIGN_DEBUG
    TpmEccDebug_FromHex(bnE,
                        "B524F552CD82B8B028476E005C377FB1"
                        "9A87E6FC682D48BB5D42E3D9B9EFFE76",
                        MAX_ECC_KEY_BYTES);
    TpmEccDebug_FromHex(bnD,
                        "128B2FA8BD433C6C068C8D803DFF7979"
                        "2A519A55171B1B650C23661D15897263",
                        MAX_ECC_KEY_BYTES);
#  endif
    // A3: Use random number generator to generate random number 1 <= k <= n-1;
    // NOTE: Ax: numbers are from the SM2 standard
loop:
{
    // Get a random number 0 < k < n
    //						libtpms modified begin
    //
    // We take a dual approach here. One for curves whose order is not at
    // the byte boundary, e.g. NIST P521, we get a random number bnK and add
    // the order to that number to have bnK1. This will not spill over into
    // a new byte and we can then use bnK1 to do the do the BnEccModMult
    // with a constant number of bytes. For curves whose order is at the
    // byte boundary we require that the random number bnK comes back with
    // a requested number of bytes.
    if (!atByteBoundary) {
         CryptoMath_GetRandomInRange(bnK, order, rand);
         CryptoMath_Add(bnK1, bnK, order);
#  ifdef _SM2_SIGN_DEBUG
    TpmEccDebug_FromHex(bnK,
                        "6CB28D99385C175C94F94E934817663F"
                        "C176D925DD72B727260DBAAE1FB2F96F",
                        MAX_ECC_KEY_BYTES);
#  endif
    // A4: Figure out the point of elliptic curve (x1, y1)=[k]G, and according
    // to details specified in 4.2.7 in Part 1 of this document, transform the
    // data type of x1 into an integer;
        if(!CryptoMath_PointMultiply(Q1, NULL, bnK1, E))
            goto loop;
    } else {
        BnGenerateRandomInRangeAllBytes((bigNum)bnK, (bigNum)order, rand);
#  ifdef _SM2_SIGN_DEBUG
    TpmEccDebug_FromHex(bnK,
                        "6CB28D99385C175C94F94E934817663F"
                        "C176D925DD72B727260DBAAE1FB2F96F",
                        MAX_ECC_KEY_BYTES);
#  endif
        if(!CryptoMath_PointMultiply(Q1, NULL, bnK, E))
            goto loop;
    }						// libtpms modified end
    // A5: Figure out 'r' = ('e' + 'x1') mod 'n',
    CryptoMath_Add(bnR, bnE, CryptoMath_PointX(Q1));
    CryptoMath_Mod(bnR, order);
#  ifdef _SM2_SIGN_DEBUG
    pAssert_RC(TpmEccDebug_HexEqual(bnR,
                                    "40F1EC59F793D9F49E09DCEF49130D41"
                                    "94F79FB1EED2CAA55BACDB49C4E755D1"));
#  endif
    // if r=0 or r+k=n, return to A3;
    if(CryptoMath_IsZero(bnR))
        goto loop;
    CryptoMath_Add(bnT, bnK, bnR);
    if(CryptoMath_UnsignedCmp(bnT, bnN) == 0)
        goto loop;
    // A6: Figure out s = ((1 + dA)^-1  (k - r  dA)) mod n,
    // if s=0, return to A3;
    // compute t = (1+dA)^-1
    CryptoMath_AddWord(bnT, bnD, 1);
    CryptoMath_ModInverse(bnT, bnT, order);
#  ifdef _SM2_SIGN_DEBUG
    pAssert_RC(TpmEccDebug_HexEqual(bnT,
                                    "79BFCF3052C80DA7B939E0C6914A18CB"
                                    "B2D96D8555256E83122743A7D4F5F956"));
#  endif
    // compute s = t * (k - r * dA) mod n
    CryptoMath_ModMult(bnS, bnR, bnD, order);
    // k - r * dA mod n = k + n - ((r * dA) mod n)
    CryptoMath_Subtract(bnS, order, bnS);
    CryptoMath_Add(bnS, bnK, bnS);
    CryptoMath_ModMult(bnS, bnS, bnT, order);
#  ifdef _SM2_SIGN_DEBUG
    pAssert_RC(TpmEccDebug_HexEqual(bnS,
                                    "6FC6DAC32C5D5CF10C77DFB20F7C2EB6"
                                    "67A457872FB09EC56327A67EC7DEEBE7"));
#  endif
    if(CryptoMath_IsZero(bnS))
        goto loop;
}
// A7: According to details specified in 4.2.1 in Part 1 of this document,
// transform the data type of r, s into bit strings, signature of message M
// is (r, s).
// This is handled by the common return code
#  ifdef _SM2_SIGN_DEBUG
    pAssert_RC(TpmEccDebug_HexEqual(bnR,
                                    "40F1EC59F793D9F49E09DCEF49130D41"
                                    "94F79FB1EED2CAA55BACDB49C4E755D1"));
    pAssert_RC(TpmEccDebug_HexEqual(bnS,
                                    "6FC6DAC32C5D5CF10C77DFB20F7C2EB6"
                                    "67A457872FB09EC56327A67EC7DEEBE7"));
#  endif
    // libtpms added begin: the private key can be computed from the signature
    // and k (bnK, bnK1 = k + order) and from (1 + dA)^-1 (bnT)
    OPENSSL_cleanse(&bnK_buf, sizeof(bnK_buf));
    OPENSSL_cleanse(&bnK1_buf, sizeof(bnK1_buf));
    OPENSSL_cleanse(&bnT_buf, sizeof(bnT_buf));
    // libtpms added end
    return TPM_RC_SUCCESS;
}

//*** TpmEcc_ValidateSignatureEcSm2()
// This function is used to validate an SM2 signature.
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE            signature not valid
TPM_RC TpmEcc_ValidateSignatureEcSm2(
    Crypt_Int*            bnR,  // IN: 'r' component of the signature
    Crypt_Int*            bnS,  // IN: 's' component of the signature
    const Crypt_EccCurve* E,    // IN: the curve used in the signature
                                //     process
    Crypt_Point*        ecQ,    // IN: the public point of the key
    const TPM2B_DIGEST* digest  // IN: the digest that was signed
)
{
    CRYPT_POINT_VAR(P);
    CRYPT_ECC_NUM(bnRp);
    CRYPT_ECC_NUM(bnT);
    CRYPT_INT_MAX_INITIALIZED(bnE, digest);
    BOOL             OK;
    const Crypt_Int* order = CryptoMath_CurveGetOrder(CryptoMath_CurveGetCurveId(E));

    if (digest->b.size == CryptoCommon_HashGetDigestSize(TPM_ALG_SHA1) &&	// libtpms added begin
	RuntimeProfileRequiresAttributeFlags(&g_RuntimeProfile,
					     RUNTIME_ATTRIBUTE_NO_SHA1_VERIFICATION))
	return TPM_RC_HASH;						// libtpms added end

#  ifdef _SM2_SIGN_DEBUG
    // Make sure that the input signature is the test signature
    pAssert_RC(TpmEccDebug_HexEqual(bnR,
                                    "40F1EC59F793D9F49E09DCEF49130D41"
                                    "94F79FB1EED2CAA55BACDB49C4E755D1"));
    pAssert_RC(TpmEccDebug_HexEqual(bnS,
                                    "6FC6DAC32C5D5CF10C77DFB20F7C2EB6"
                                    "67A457872FB09EC56327A67EC7DEEBE7"));
#  endif
    // b)   compute t  := (r + s) mod n
    CryptoMath_Add(bnT, bnR, bnS);
    CryptoMath_Mod(bnT, order);
#  ifdef _SM2_SIGN_DEBUG
    pAssert_RC(TpmEccDebug_HexEqual(bnT,
                                    "2B75F07ED7ECE7CCC1C8986B991F441A"
                                    "D324D6D619FE06DD63ED32E0C997C801"));
#  endif
    // c)   verify that t > 0
    OK = !CryptoMath_IsZero(bnT);
    if(!OK)
        // set T to a value that should allow rest of the computations to run
        // without trouble
        CryptoMath_Copy(bnT, bnS);
    // d)   compute (x, y) := [s]G + [t]Q
    OK = CryptoMath_PointMultiplyAndAdd(P, NULL, bnS, ecQ, bnT, E);
#  ifdef _SM2_SIGN_DEBUG
    pAssert_RC(OK
               && TpmEccDebug_HexEqual(CryptoMath_PointX(P),
                                       "110FCDA57615705D5E7B9324AC4B856D"
                                       "23E6D9188B2AE47759514657CE25D112"));
#  endif
    // e)   compute r' := (e + x) mod n (the x coordinate is in bnT)
    OK = OK && CryptoMath_Add(bnRp, bnE, CryptoMath_PointX(P));
    OK = OK && CryptoMath_Mod(bnRp, order);

    // f)   verify that r' = r
    OK = OK && (CryptoMath_UnsignedCmp(bnR, bnRp) == 0);

    if(!OK)
        return TPM_RC_SIGNATURE;
    else
        return TPM_RC_SUCCESS;
}

#endif  // ALG_ECC && ALG_SM2
