// SPDX-License-Identifier: LicenseRef-TCGL

/*			     Written by Ken Goldman				*/
/*		       IBM Thomas J. Watson Research Center			*/
/*										*/
/*  (c) Copyright IBM Corp. and others, 2016					*/

#ifndef TPMTOOSSLDESSUPPORT_FP_H
#define TPMTOOSSLDESSUPPORT_FP_H

void
TDES_set_encrypt_key(
		     const BYTE                  *key,
		     UINT16                       keySizeInBits,
		     tpmKeyScheduleTDES          *keySchedule
		     );
void TDES_encrypt(
		  const BYTE              *in,
		  BYTE                    *out,
		  tpmKeyScheduleTDES      *ks
		  );
void TDES_decrypt(
		  const BYTE          *in,
		  BYTE                *out,
		  tpmKeyScheduleTDES   *ks
		  );


#endif
