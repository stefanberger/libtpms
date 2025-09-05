// SPDX-License-Identifier: BSD-2-Clause

// This is the interface expected of the ECC Crypto Library.

#ifndef _CRYPTOLIBS_ECC_INTERFACE_H_
#define _CRYPTOLIBS_ECC_INTERFACE_H_

#include "CryptoRand_Interface.h"

//
// Library initialization
//

//*** CryptoEcc_LibInit()
// This function is called at _TPM_Init.
LIB_EXPORT BOOL CryptoEcc_LibInit(void);

//*** CryptoEcc_LibStartup()
// This function is called at TPM2_Startup().
LIB_EXPORT BOOL CryptoEcc_LibStartup(void);

//*** CryptoEcc_LibSimulationEnd()
// (Simulator-only) This function is called when the simulator shuts down.
LIB_EXPORT void CryptoEcc_LibSimulationEnd(void);

//
// Key generation
//

//*** CryptoEcc_GenerateKey()
// This function generates an ECC key pair based on the input parameters.
// This routine uses KDFa to produce candidate numbers. The method is according
// to FIPS 186-3, section B.1.2 "Key Pair Generation by Testing Candidates."
// According to the method in FIPS 186-3, the resulting private value 'd' should be
// 1 <= 'd' < 'n' where 'n' is the order of the base point.
//
// It is a fatal error if 'Qout', 'dOut', is not provided (is NULL).
//
// If the curve is not supported
// If 'seed' is not provided, then a random number will be used for the key
//  Return Type: TPM_RC
//      TPM_RC_CURVE            curve is not supported
//      TPM_RC_NO_RESULT        could not verify key with signature (FIPS only)
LIB_EXPORT TPM_RC CryptoEcc_GenerateKey(
    TPMT_PUBLIC* publicArea,    // IN/OUT: The public area template for
                                //      the new key. The public key
                                //      area will be replaced computed
                                //      ECC public key
    TPMT_SENSITIVE* sensitive,  // OUT: the sensitive area will be
                                //      updated to contain the private
                                //      ECC key and the symmetric
                                //      encryption key
    RAND_STATE* rand            // IN: if not NULL, the deterministic
                                //     RNG state
);

//***CryptoEcc_NewKeyPair(***)
// This function creates an ephemeral ECC. It is ephemeral in that
// is expected that the private part of the key will be discarded
LIB_EXPORT TPM_RC CryptoEcc_NewKeyPair(
    TPMS_ECC_POINT*      Qout,    // OUT: the public point
    TPM2B_ECC_PARAMETER* dOut,    // OUT: the private scalar
    TPM_ECC_CURVE        curveId  // IN: the curve for the key
);

//
// Key validation and curve parameters
//

LIB_EXPORT BOOL CryptoEcc_IsValidPrivateKey(TPM2B_ECC_PARAMETER* d,
                                            TPM_ECC_CURVE        curveId);

//*** CryptoEcc_IsPointOnCurve()
// This function is used to test if a point is on a defined curve. It does this
// by checking that 'y'^2 mod 'p' = 'x'^3 + 'a'*'x' + 'b' mod 'p'.
//
// It is a fatal error if 'Q' is not specified (is NULL).
//  Return Type: BOOL
//      TRUE(1)         point is on curve
//      FALSE(0)        point is not on curve or curve is not supported
LIB_EXPORT BOOL CryptoEcc_IsPointOnCurve(
    TPM_ECC_CURVE   curveId,  // IN: the curve selector
    TPMS_ECC_POINT* Qin       // IN: the point.
);

//*** CryptoEcc_GetKeySizeForCurve()
// This function returns the key size in bits of the indicated curve.
LIB_EXPORT UINT16 CryptoEcc_GetKeySizeForCurve(TPM_ECC_CURVE curveId  // IN: the curve
);

//*** CryptoEcc_GetParameters()
// This function returns the ECC parameter details of the given curve.
//  Return Type: BOOL
//      TRUE(1)         success
//      FALSE(0)        unsupported ECC curve ID
BOOL CryptoEcc_GetParameters(
    TPM_ECC_CURVE              curveId,    // IN: ECC curve ID
    TPMS_ALGORITHM_DETAIL_ECC* parameters  // OUT: ECC parameters
);

//*** CryptoEcc_GetParametersByCurveId()
// This function returns a pointer to the curve data that is associated with
// the indicated curveId.
// If there is no curve with the indicated ID, the function returns NULL. This
// function is in this module so that it can be called by GetCurve data.
//  Return Type: const TPM_ECC_CURVE_METADATA
//      NULL            curve with the indicated TPM_ECC_CURVE is not implemented
//      != NULL         pointer to the curve data
LIB_EXPORT const TPM_ECC_CURVE_METADATA* CryptoEcc_GetParametersByCurveId(
    TPM_ECC_CURVE curveId  // IN: the curveID
);

//*** CryptoEcc_CapGetCurve()
// This function returns the list of implemented ECC curves.
//  Return Type: TPMI_YES_NO
//      YES             if no more ECC curve is available
//      NO              if there are more ECC curves not reported
TPMI_YES_NO
CryptoEcc_CapGetCurve(TPM_ECC_CURVE   curveID,   // IN: the starting ECC curve
                      UINT32          maxCount,  // IN: count of returned curves
                      TPML_ECC_CURVE* curveList  // OUT: ECC curve list
);

//*** CryptoEcc_CapGetOneECCCurve()
// This function returns whether the ECC curve is implemented.
BOOL CryptoEcc_CapGetOneECCCurve(TPM_ECC_CURVE curveID  // IN: the  ECC curve
);

//***CryptoCommon_EccGetOID()
// TODO: The OID of an ECC curve doesn't depend on the implementation.
// This function could be rewritten and put into CryptoCommon in the future.
const BYTE* CryptoCommon_EccGetOID(TPM_ECC_CURVE curveId);

//
// Key usage
//

//*** CryptoEcc_Sign()
// This function is the dispatch function for the various ECC-based
// signing schemes.
// There is a bit of ugliness to the parameter passing. In order to test this,
// we sometime would like to use a deterministic RNG so that we can get the same
// signatures during testing. The easiest way to do this for most schemes is to
// pass in a deterministic RNG and let it return canned values during testing.
// There is a competing need for a canned parameter to use in ECDAA. To accommodate
// both needs with minimal fuss, a special type of RAND_STATE is defined to carry
// the address of the commit value. The setup and handling of this is not very
// different for the caller than what was in previous versions of the code.
//  Return Type: TPM_RC
//      TPM_RC_SCHEME            'scheme' is not supported
LIB_EXPORT TPM_RC CryptoEcc_Sign(TPMT_SIGNATURE* signature,  // OUT: signature
                                 OBJECT* signKey,  // IN: ECC key to sign the hash
                                 const TPM2B_DIGEST* digest,  // IN: digest to sign
                                 TPMT_ECC_SCHEME*    scheme,  // IN: signing scheme
                                 RAND_STATE*         rand);

//*** CryptoEcc_ValidateSignature()
// This function validates an EcDsa or EcSchnorr signature.
// The point 'Qin' needs to have been validated to be on the curve of 'curveId'.
//  Return Type: TPM_RC
//      TPM_RC_SIGNATURE            not a valid signature
LIB_EXPORT TPM_RC CryptoEcc_ValidateSignature(
    TPMT_SIGNATURE*     signature,  // IN: signature to be verified
    OBJECT*             signKey,    // IN: ECC key signed the hash
    const TPM2B_DIGEST* digest      // IN: digest that was signed
);

//*** CryptoEcc_PointMultiply()
// This function computes 'R' := ['dIn']'G' + ['uIn']'QIn'. Where 'dIn' and
// 'uIn' are scalars, 'G' and 'QIn' are points on the specified curve and 'G' is the
// default generator of the curve.
//
// The 'xOut' and 'yOut' parameters are optional and may be set to NULL if not
// used.
//
// It is not necessary to provide 'uIn' if 'QIn' is specified but one of 'uIn' and
// 'dIn' must be provided. If 'dIn' and 'QIn' are specified but 'uIn' is not
// provided, then 'R' = ['dIn']'QIn'.
//
// If the multiply produces the point at infinity, the TPM_RC_NO_RESULT is returned.
//
// The sizes of 'xOut' and yOut' will be set to be the size of the degree of
// the curve
//
// It is a fatal error if 'dIn' and 'uIn' are both unspecified (NULL) or if 'Qin'
// or 'Rout' is unspecified.
//
//  Return Type: TPM_RC
//      TPM_RC_ECC_POINT         the point 'Pin' or 'Qin' is not on the curve
//      TPM_RC_NO_RESULT         the product point is at infinity
//      TPM_RC_CURVE             bad curve
//      TPM_RC_VALUE             'dIn' or 'uIn' out of range
//
LIB_EXPORT TPM_RC CryptoEcc_PointMultiply(
    TPMS_ECC_POINT*      Rout,     // OUT: the product point R
    TPM_ECC_CURVE        curveId,  // IN: the curve to use
    TPMS_ECC_POINT*      Pin,      // IN: first point (can be null)
    TPM2B_ECC_PARAMETER* dIn,      // IN: scalar value for [dIn]Qin
                                   //     the Pin
    TPMS_ECC_POINT*      Qin,      // IN: point Q
    TPM2B_ECC_PARAMETER* uIn       // IN: scalar value for the multiplier
                                   //     of Q
);

//
// Helpers for split ECC signature operations
//

//*** CryptoEcc_Commit()
// This function is called when the count value is committed. The 'gr.commitArray'
// value associated with the current count value is SET and g_commitCounter is
// incremented. The low-order 16 bits of old value of the counter is returned.
UINT16
CryptoEcc_Commit(void);

//***CryptoEcc_CommitCompute()
// This function performs the point multiply operations required by TPM2_Commit.
//
// If 'B' or 'M' is provided, they must be on the curve defined by 'curveId'. This
// routine does not check that they are on the curve and results are unpredictable
// if they are not.
//
// It is a fatal error if 'r' is NULL. If 'B' is not NULL, then it is a
// fatal error if 'd' is NULL or if 'K' and 'L' are both NULL.
// If 'M' is not NULL, then it is a fatal error if 'E' is NULL.
//
//  Return Type: TPM_RC
//      TPM_RC_NO_RESULT        if 'K', 'L' or 'E' was computed to be the point
//                              at infinity
//      TPM_RC_CANCELED         a cancel indication was asserted during this
//                              function
LIB_EXPORT TPM_RC CryptoEcc_CommitCompute(
    TPMS_ECC_POINT*      K,        // OUT: [d]B or [r]Q
    TPMS_ECC_POINT*      L,        // OUT: [r]B
    TPMS_ECC_POINT*      E,        // OUT: [r]M
    TPM_ECC_CURVE        curveId,  // IN: the curve for the computations
    TPMS_ECC_POINT*      M,        // IN: M (optional)
    TPMS_ECC_POINT*      B,        // IN: B (optional)
    TPM2B_ECC_PARAMETER* d,        // IN: d (optional)
    TPM2B_ECC_PARAMETER* r         // IN: the computed r value (required)
);

//*** CryptoEcc_EndCommit()
// This function is called when the signing operation using the committed value
// is completed. It clears the gr.commitArray bit associated with the count
// value so that it can't be used again.
void CryptoEcc_EndCommit(UINT16 c  // IN: the counter value of the commitment
);

//*** CryptoEcc_GetPrimeModulusForCurve
// This function fetches the prime modulus for the curve. The TPM2B bytes are
// always in big-endian ordering (most significant byte first).  If 'size' is
// non-zero and less than required by `value` then an error is returned. If
// `size` is non-zero and larger than `value`, the result buffer is padded
// with zeros. If `size` is zero, then the TPM2B is assumed to be large enough
// for the data and a2b->size will be adjusted accordingly.
BOOL CryptoEcc_GetPrimeModulusForCurve(
    TPMI_ECC_CURVE curve,
    TPM2B*         a2B,  // OUT: buffer for output
    NUMBYTES       size  // IN: Size of output buffer - see comments.
);

//*** CryptoEcc_GenerateR()
// This function computes the commit random value for a split signing scheme.
//
// If 'c' is NULL, it indicates that 'r' is being generated
// for TPM2_Commit.
// If 'c' is not NULL, the TPM will validate that the 'gr.commitArray'
// bit associated with the input value of 'c' is SET. If not, the TPM
// returns FALSE and no 'r' value is generated.
//  Return Type: BOOL
//      TRUE(1)         r value computed
//      FALSE(0)        no r value computed
BOOL CryptoEcc_GenerateR(TPM2B_ECC_PARAMETER* r,  // OUT: the generated random value
                         UINT16*              c,  // IN/OUT: count value.
                         TPMI_ECC_CURVE       curveID,  // IN: the curve for the value
                         TPM2B_NAME*          name  // IN: optional name of a key to
                                                    //     associate with 'r'
);

//
// Command-specific helpers
//

//*** CryptoEcc_Decrypt()
// This function performs ECC decryption and integrity check of the input data.
//  Return Type: TPM_RC
//      TPM_RC_CURVE            unsupported curve
//      TPM_RC_HASH             hash not allowed
//      TPM_RC_SCHEME           'scheme' is not supported
//      TPM_RC_NO_RESULT        internal error in big number processing
//      TPM_RC_VALUE            C3 did not match hash of recovered data
LIB_EXPORT TPM_RC CryptoEcc_Decrypt(
    OBJECT*           key,        // IN: key used for data recovery
    TPMT_KDF_SCHEME*  scheme,     // IN: scheme to use.
    TPM2B_MAX_BUFFER* plainText,  // OUT: the recovered text
    TPMS_ECC_POINT*   c1,         // IN: public ephemeral key
    TPM2B_MAX_BUFFER* c2,         // IN: obfuscated text
    TPM2B_DIGEST*     c3          // IN: digest of ephemeral key
                                  //      and plainText
);

//*** CryptoEcc_Encrypt()
//This function performs ECC-based data obfuscation. The only scheme that is currently
// supported is MGF1 based. See Part 1, Annex D for details.
//  Return Type: TPM_RC
//      TPM_RC_CURVE            unsupported curve
//      TPM_RC_HASH             hash not allowed
//      TPM_RC_SCHEME           'scheme' is not supported
//      TPM_RC_NO_RESULT        internal error in big number processing
LIB_EXPORT TPM_RC CryptoEcc_Encrypt(
    OBJECT*           key,        // IN: public key of recipient
    TPMT_KDF_SCHEME*  scheme,     // IN: scheme to use.
    TPM2B_MAX_BUFFER* plainText,  // IN: the text to obfuscate
    TPMS_ECC_POINT*   c1,         // OUT: public ephemeral key
    TPM2B_MAX_BUFFER* c2,         // OUT: obfuscated text
    TPM2B_DIGEST*     c3          // OUT: digest of ephemeral key
                                  //      and plainText
);

//*** CryptoEcc_2PhaseKeyExchange()
// This function is the dispatch routine for the EC key exchange functions that use
// two ephemeral and two static keys.
//  Return Type: TPM_RC
//      TPM_RC_SCHEME             scheme is not defined
LIB_EXPORT TPM_RC CryptoEcc_2PhaseKeyExchange(
    TPMS_ECC_POINT*      outZ1,    // OUT: a computed point
    TPMS_ECC_POINT*      outZ2,    // OUT: and optional second point
    TPM_ECC_CURVE        curveId,  // IN: the curve for the computations
    TPM_ALG_ID           scheme,   // IN: the key exchange scheme
    TPM2B_ECC_PARAMETER* dsA,      // IN: static private TPM key
    TPM2B_ECC_PARAMETER* deA,      // IN: ephemeral private TPM key
    TPMS_ECC_POINT*      QsB,      // IN: static public party B key
    TPMS_ECC_POINT*      QeB       // IN: ephemeral public party B key
);

//
// Misc
//

//*** CryptoEcc_DivideB()
// Divide an integer ('n') by an integer ('d') producing a quotient ('q') and
// a remainder ('r'). If 'q' or 'r' is not needed, then the pointer to them
// may be set to NULL.
//
//  Return Type: TPM_RC
//      TPM_RC_NO_RESULT         'q' or 'r' is too small to receive the result
//
LIB_EXPORT TPM_RC CryptoEcc_DivideB(const TPM2B* n,  // IN: numerator
                                    const TPM2B* d,  // IN: denominator
                                    TPM2B*       q,  // OUT: quotient
                                    TPM2B*       r   // OUT: remainder
);

#endif  // __CRYPTOLIBS_ECC_INTERFACE_H_
