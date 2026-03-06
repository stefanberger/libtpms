// SPDX-License-Identifier: LicenseRef-TCGL

/*			     Written by Ken Goldman				*/
/*		       IBM Thomas J. Watson Research Center			*/
/*										*/
/*  (c) Copyright IBM Corp. and others, 2016					*/

#ifndef CRYPTDES_FP_H
#define CRYPTDES_FP_H

UINT64
CryptSetOddByteParity(
		      UINT64          k
		      );
BOOL
CryptDesValidateKey(
		    TPM2B_SYM_KEY       *desKey     // IN: key to validate
		    );
TPM_RC
CryptGenerateKeyDes(
		    TPMT_PUBLIC             *publicArea,        // IN/OUT: The public area template
		    //     for the new key.
		    TPMT_SENSITIVE          *sensitive,         // OUT: sensitive area
		    RAND_STATE              *rand               // IN: the "entropy" source for
		    );


#endif
