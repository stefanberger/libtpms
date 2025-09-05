// SPDX-License-Identifier: BSD-2-Clause


#if CC_ReadClock  // Command must be enabled

#  ifndef _TPM_INCLUDE_PRIVATE_PROTOTYPES_READCLOCK_FP_H_
#    define _TPM_INCLUDE_PRIVATE_PROTOTYPES_READCLOCK_FP_H_

// Input/output structure definitions

typedef struct
{
} ReadClock_In;

typedef struct
{
    TPMS_TIME_INFO currentTime;
} ReadClock_Out;

// Function prototype
TPM_RC
TPM2_ReadClock(ReadClock_In* in, ReadClock_Out* out);

#  endif  // _TPM_INCLUDE_PRIVATE_PROTOTYPES_READCLOCK_FP_H_
#endif    // CC_ReadClock
