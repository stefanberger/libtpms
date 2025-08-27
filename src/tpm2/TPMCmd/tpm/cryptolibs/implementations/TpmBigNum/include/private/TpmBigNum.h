// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
// This file contains the headers necessary to build the tpm big num library.
// This header is private to TpmBigNum and isn't published.

// TODO_RENAME_INC_FOLDER: public refers to the TPM_CoreLib public headers
#include <tpm_public/tpm_public.h>
#include <tpm_public/prototypes/TpmFail_fp.h>
// TODO_RENAME_INC_FOLDER: private refers to the TPM_CoreLib private(protected) headers
#include <tpm_public/TpmAlgorithmDefines.h>
#include <tpm_public/GpMacros.h>  // required for TpmFail_fp.h
#include <tpm_public/Capabilities.h>
#include <tpm_public/TpmTypes.h>  // requires capabilities & GpMacros
#include <TpmBigNum/TpmToTpmBigNumMath.h>
#include "TpmBigNum/BnSupport_Interface.h"
#include "TpmBigNum/BnConvert_fp.h"
#include "TpmBigNum/BnMemory_fp.h"
#include "TpmBigNum/BnMath_fp.h"
#include <CryptoMath_Interface.h>
