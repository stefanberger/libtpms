// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
// This file contains the headers necessary to build the Open SSL support for
// the TpmBigNum library.
#ifndef _CRYPTOLIBS_OSSL_BNOSSL_H_
#define _CRYPTOLIBS_OSSL_BNOSSL_H_

#define OPENSSL_TPMBIGNUM

// TODO_RENAME_INC_FOLDER: public refers to the TPM_CoreLib public headers
#include <tpm_public/tpm_public.h>
#include <tpm_public/prototypes/TpmFail_fp.h>
#include <Ossl/Bignum.h>
// TODO_RENAME_INC_FOLDER: these refer to TpmBigNum protected headers
#include <TpmBigNum/BnSupport_Interface.h>
#include <TpmBigNum/BnMemory_fp.h>
#include <TpmBigNum/BnMath_fp.h>
#include <TpmBigNum/BnConvert_fp.h>

#if CRYPTO_LIB_REPORTING
#  include <CryptoInterface.h>

//*** OsslGetVersion()
// Report the current version of OpenSSL.
void OsslGetVersion(_CRYPTO_IMPL_DESCRIPTION* result);

#endif  // CRYPTO_LIB_REPORTING

#endif  // _CRYPTOLIBS_OSSL_BNOSSL_H_
