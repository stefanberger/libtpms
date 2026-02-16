// SPDX-License-Identifier: BSD-2-Clause

#ifndef COMMAND_DISPATCHER_H
#define COMMAND_DISPATCHER_H

#include "Tpm.h"
#include "private/DispatchID.h"

// Example: TPM2_Create
typedef TPM_RC (*CommandHandler)(void* in, void* out);

#endif  // COMMAND_DISPATCHER_H
