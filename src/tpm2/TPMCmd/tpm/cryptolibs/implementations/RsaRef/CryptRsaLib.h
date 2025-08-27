// SPDX-License-Identifier: BSD-2-Clause

#include <tpm_public/tpm_public.h>
#include <tpm_public/prototypes/TpmFail_fp.h>
// TODO_RENAME_INC_FOLDER: private refers to the TPM_CoreLib private(protected) headers
#include <tpm_public/TpmAlgorithmDefines.h>
#include <tpm_public/GpMacros.h>  // requires TpmFail_fp.h
#include <tpm_public/Capabilities.h>
#include <tpm_public/TpmTypes.h>  // requires capabilities & GpMacros
#include <TpmBigNum/TpmToTpmBigNumMath.h>
#include "TpmBigNum/BnSupport_Interface.h"
#include "TpmBigNum/BnConvert_fp.h"
#include "TpmBigNum/BnMemory_fp.h"
#include "TpmBigNum/BnMath_fp.h"
#include <CryptoMath_Interface.h>
#include <private/CryptRsa.h>
#include <private/CryptPrime_fp.h>
#include <private/CryptPrimeSieve_fp.h>
#include <private/prototypes/TpmMath_Util_fp.h>
#include <private/RsaPadding_fp.h>
#include <private/RsaUtil_fp.h>
