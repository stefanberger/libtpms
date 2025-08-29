// SPDX-License-Identifier: BSD-2-Clause

// This file contains the RSA-related structures and defines.

#ifndef _CRYPT_RSA_H
#define _CRYPT_RSA_H

#include <CryptoRand_Interface.h>

// These values are used in the Crypt_Int* representation of various RSA values.
// define ci_rsa_t as buffer containing a CRYPT_INT object with space for
// (MAX_RSA_KEY_BITS) of actual data.
CRYPT_INT_TYPE(rsa, MAX_RSA_KEY_BITS);
#define CRYPT_RSA_VAR(name) CRYPT_INT_VAR(name, MAX_RSA_KEY_BITS)
#define CRYPT_RSA_INITIALIZED(name, initializer) \
    CRYPT_INT_INITIALIZED(name, MAX_RSA_KEY_BITS, initializer)

#define CRYPT_PRIME_VAR(name) CRYPT_INT_VAR(name, (MAX_RSA_KEY_BITS / 2))
// define ci_prime_t as buffer containing a CRYPT_INT object with space for
// (MAX_RSA_KEY_BITS/2) of actual data.
CRYPT_INT_TYPE(prime, (MAX_RSA_KEY_BITS / 2));
#define CRYPT_PRIME_INITIALIZED(name, initializer) \
    CRYPT_INT_INITIALIZED(name, MAX_RSA_KEY_BITS / 2, initializer)

typedef struct privateExponent
{
#if CRT_FORMAT_RSA
    Crypt_Int* P;
    Crypt_Int* Q;
    Crypt_Int* dP;
    Crypt_Int* dQ;
    Crypt_Int* qInv;
    // actual prime-sized values
    ci_prime_t entries[5];
#else
    Crypt_Int* P;
    Crypt_Int* Q;
    // actual prime-sized values
    ci_prime_t entries[2];
    // full-size private exponent
    Crypt_Int* D;
    ci_rsa_t   dEntry;
#endif  // CRT_FORMAT_RSA
} privateExponent;

#define NEW_PRIVATE_EXPONENT(X) \
    privateExponent  _##X = { 0 }; /* libtpms changed */ \
    privateExponent* X = TpmRsaUtil_InitializeExponent(&(_##X))

					// libtpms added begin: keep old privateExponent
/* The privateExponentOld is part of the OBJECT and we keep it there even though
 * upstream got rid of it and stores Q, dP, dQ, and qInv by appending them to
 * P stored in TPMT_SENSITIVE.TPMU_SENSITIVE_COMPOSITE.TPM2B_PRIVATE_KEY_RSA
 */
typedef struct privateExponentOld
{
    ci_prime_t          Q;
    ci_prime_t          dP;
    ci_prime_t          dQ;
    ci_prime_t          qInv;
} privateExponent_t;

#include "BnMemory_fp.h"

static inline void RsaInitializeExponentOld(privateExponent_t* pExp)
{
    BN_INIT(pExp->Q);
    BN_INIT(pExp->dP);
    BN_INIT(pExp->dQ);
    BN_INIT(pExp->qInv);
}

static inline void RsaSetExponentOld(privateExponent_t* pExp,  // OUT
				     privateExponent*   Z      // IN
				     )
{
    // pExp->Q must be set elsewhere
    CryptoMath_Copy((Crypt_Int*)&pExp->dP, Z->dP);
    CryptoMath_Copy((Crypt_Int*)&pExp->dQ, Z->dQ);
    CryptoMath_Copy((Crypt_Int*)&pExp->qInv, Z->qInv);
}

static inline void RsaSetExponentFromOld(privateExponent*   Z,     // OUT
					 privateExponent_t* pExp   // IN
					 )
{
    CryptoMath_Copy(Z->Q, (Crypt_Int*)&pExp->Q);
    CryptoMath_Copy(Z->dP, (Crypt_Int*)&pExp->dP);
    CryptoMath_Copy(Z->dQ, (Crypt_Int*)&pExp->dQ);
    CryptoMath_Copy(Z->qInv, (Crypt_Int*)&pExp->qInv);
}
					// libtpms added end
#endif  // _CRYPT_RSA_H
