// SPDX-License-Identifier: BSD-2-Clause


#ifndef _CRYPTOLIBS_TPMBIGNUM_BNDEBUG_H_
#define _CRYPTOLIBS_TPMBIGNUM_BNDEBUG_H_

#if ENABLE_TPM_DEBUG_PRINT && ENABLE_CRYPTO_DEBUG

void _bnDebug_printBigNum(const char* name, const Crypt_Int* value);
void _bnDebug_printBigNumFull(const char* name, const Crypt_Int* value);
void _bnDebug_printBigPoint(const char* name, const Crypt_Point* value);
void _bnDebug_printTPMS_ECC_POINT(const char* name, const TPMS_ECC_POINT* value);
void _bnDebug_printTpm2B(const char* name, const TPM2B* value, BOOL reverse);

#endif

#endif  // _CRYPTOLIBS_TPMBIGNUM_BNDEBUG_H_
