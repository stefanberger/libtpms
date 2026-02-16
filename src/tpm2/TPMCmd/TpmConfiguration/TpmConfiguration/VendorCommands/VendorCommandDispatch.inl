// SPDX-License-Identifier: BSD-2-Clause

//
// Vendor command dispatch tables
//
// This file contains the dispatch table definitions for vendor commands.
// See CommandDispatch.inl for more details about dispatch tables.
//
// The difference between vendor commands and TPM commands is in the handling.
// Vendor commands collate all dispatch tables into a global table called
// `vendorCommandDispatch` (defined at the bottom of this file), whereas TPM
// commands reference individual dispatch tables using X-macros defined in
// "DispatchID.h". However, once the dispatch table is retrieved, command
// parsing is identical.
//
// For implementors of new vendor commands, it is expected to define all of
// the following in addition to the dispatch table here:
//
// - TPM_CC_<command>: the command code for the vendor command
//   ("VendorCommandList.h")
// - <command>_In: the input struct to the command handler
//   ("prototypes/<command>_fp.h")
// - <command>_Out: the output struct populated by the command handler
//   ("prototypes/<command>_fp.h")
// - TPM2_<command>: the command handler for the vendor command
//    - declaration: "prototypes/<command>_fp.h"
//    - implementation: "TpmConfiguration/TpmVendorCommandHandlers/<command>.c"
// - Attributes for the command in "CommandAttributeData_s_ccAttr.inl" and
//   "CommandAttributeData_s_commandAttributes.inl".
//
// The command should be hooked up in the following locations:
//
// - "TPMCmd/tpm/include/private/Commands.h" conditionally includes the
//   function prototype header (<command>_fp.h).
// - Install the headers in "TpmConfiguration/CMakeLists.txt".
// - Add to the target_sources in
//   "TpmConfiguration/TpmVendorCommandHandlers/CMakeLists.txt".

#include "CommandDispatcher.h"

// clang-format off
#if CC_Vendor_TCG_Test
#define CURRENT_TPM_COMMAND Vendor_TCG_Test
MAKE_DISPATCH_TABLE(
    // Command input handles

    MAKE_DISPATCH_SEPARATOR(START_INPUT_PARAMETERS),
    // Command input parameters
    MAKE_INPUT_DISPATCH_ENTRY(MARSHAL_ID_TPM2B_DATA, inputData),

    MAKE_DISPATCH_SEPARATOR(START_OUTPUT_HANDLES),
    // Response output handles

    MAKE_DISPATCH_SEPARATOR(START_OUTPUT_PARAMETERS),
    // Response output parameters
    MAKE_OUTPUT_DISPATCH_ENTRY(MARSHAL_ID_TPM2B_DATA, outputData),
);
#undef CURRENT_TPM_COMMAND
#endif  // CC_Vendor_TCG_Test
// clang-format on

const VendorDispatchId vendorCommandDispatch[] = {
#if CC_Vendor_TCG_Test
    MAKE_VENDOR_DISPATCH_ID(Vendor_TCG_Test),
#endif  // CC_Vendor_TCG_Test
};
