
#ifndef _TPM_TO_ECC_REF_ECC_FUNCTIONS_H
#define _TPM_TO_ECC_REF_ECC_FUNCTIONS_H

#define TpmEcc_SignEcdsa(bnR, bnS, E, bnD, digest, rand) \
    TpmEcc_SignEcdsaOssl(bnR, bnS, E, bnD, digest, rand)

#define TpmEcc_ValidateSignatureEcdsa(bnR, bnS, E, ecQ, digest) \
    TpmEcc_ValidateSignatureEcdsaOssl(bnR, bnS, E, ecQ, digest)

#include "EccOssl_fp.h"

#endif
