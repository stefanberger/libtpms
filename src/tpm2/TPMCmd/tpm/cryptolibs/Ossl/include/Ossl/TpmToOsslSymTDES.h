// SPDX-License-Identifier: LicenseRef-TCGL

/*		Splice the OpenSSL() library into the TPM code.    		*/
/*			     Written by Ken Goldman				*/
/*		       IBM Thomas J. Watson Research Center			*/
/*										*/
/*  (c) Copyright IBM Corp. and others, 2016 - 2026				*/

#ifndef TPMTOOSSLSYMTDES_H
#define TPMTOOSSLSYMTDES_H

#include <openssl/des.h>

#define TpmCryptSetEncryptKeyTDES(key, keySizeInBits, schedule)		\
    TDES_set_encrypt_key((key), (keySizeInBits), (tpmKeyScheduleTDES *)(schedule))
#define TpmCryptSetDecryptKeyTDES(key, keySizeInBits, schedule)		\
    TDES_set_encrypt_key((key), (keySizeInBits), (tpmKeyScheduleTDES *)(schedule))

#define TpmCryptEncryptTDES         TDES_encrypt
#define TpmCryptDecryptTDES         TDES_decrypt
#define tpmKeyScheduleTDES          DES_key_schedule

#if ALG_TDES
# include "TpmToOsslDesSupport_fp.h"
#endif

#endif /* TPMTOOSSLSYMTDES_H */

