
// Hooks to swap the ECC implementation at the TPM Crypt* functional interface.
//
// NOTE: CAUTION - This implementation does a direct, brute-force lift of these
// functions from the CoreLib.  It works, but this library has a bunch of internal
// dependencies on private TPM headers.  Because this hasn't been factored out as
// a clean interface there is currently a CRITICAL bit of implementation that
// any other implementation must replicate in order to work with the CoreLib.
//
// Any new implementation here must be careful, especially if only some functions
// are customized.
//
#ifndef _TPM_TO_ECC_REF_ECC_FUNCTIONS_H
#define _TPM_TO_ECC_REF_ECC_FUNCTIONS_H

#define TpmEcc_SignEcdsa(bnR, bnS, E, bnD, digest, rand) \
    TpmEcc_SignEcdsaReference(bnR, bnS, E, bnD, digest, rand)

#define TpmEcc_ValidateSignatureEcdsa(bnR, bnS, E, ecQ, digest) \
    TpmEcc_ValidateSignatureEcdsaReference(bnR, bnS, E, ecQ, digest)

#include "EccRef_fp.h"	// libtpms added

#endif
