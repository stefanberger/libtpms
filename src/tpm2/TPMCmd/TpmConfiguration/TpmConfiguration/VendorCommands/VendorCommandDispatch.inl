// SPDX-License-Identifier: BSD-2-Clause

// This file contains a definition of a vendor command handler for CommandDispatcher.c.
//
#include "CommandDispatcher.h"

#if CC_Vendor_TCG_Test
const FieldDispatchEntry Vendor_TCG_Test_inHandles[]    = {};
const FieldDispatchEntry Vendor_TCG_Test_inParameters[] = {
    {
        .targetOffset = offsetof(Vendor_TCG_Test_In, inputData),
        .marshalID    = MARSHAL_ID_TPM2B_DATA,
    },
};
const FieldDispatchEntry Vendor_TCG_Test_outHandles[]    = {};
const FieldDispatchEntry Vendor_TCG_Test_outParameters[] = {
    {
        .targetOffset = offsetof(Vendor_TCG_Test_Out, outputData),
        .marshalID    = MARSHAL_ID_TPM2B_DATA,
    },
};
#endif  // CC_Vendor_TCG_Test

const VendorDispatchEntry vendorCommandDispatch[] = {
#if CC_Vendor_TCG_Test
    {
        .commandCode    = TPM_CC_Vendor_TCG_Test,
        .commandHandler = (VendorCommandHandler)&TPM2_Vendor_TCG_Test,
        .innerEntry =
            {
                .maxInSize          = sizeof(Vendor_TCG_Test_In),
                .maxOutSize         = sizeof(Vendor_TCG_Test_Out),
                .inHandles          = Vendor_TCG_Test_inHandles,
                .inHandlesCount     = ARRAYSIZE(Vendor_TCG_Test_inHandles),
                .inParameters       = Vendor_TCG_Test_inParameters,
                .inParametersCount  = ARRAYSIZE(Vendor_TCG_Test_inParameters),
                .outHandles         = Vendor_TCG_Test_outHandles,
                .outHandlesCount    = ARRAYSIZE(Vendor_TCG_Test_outHandles),
                .outParameters      = Vendor_TCG_Test_outParameters,
                .outParametersCount = ARRAYSIZE(Vendor_TCG_Test_outParameters),
            },
    },
#endif  // CC_Vendor_TCG_Test
};
