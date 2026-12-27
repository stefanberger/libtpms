// SPDX-License-Identifier: BSD-2-Clause

#include "Tpm.h"
#include "private/MarshalID.h"
#include "private/DispatchID.h" // libtpms added

TPM_RC MarshalUnmarshalByID(
    void* target, BYTE** buffer, INT32* size, BOOL marshal, MARSHAL_ID id)
{

// This will get plugged into each value in MARSHAL_ID_VALUES inside the switch statement.
#define DO_MARSHAL_ID(_id_) \
    case MARSHAL_ID_##_id_: \
        return _id_##_MarshalUnmarshal(target, buffer, size, marshal);

    switch(id)
    {
        MARSHAL_ID_VALUES
        case MARSHAL_ID_DISPATCH_TABLE_SEPARATOR:
        default:
            TPM_DEBUG_PRINTF("MarshalUnmarshalByID was given unsupported MARSHAL_ID "
                             "value %d\n",
                             id);
            FAIL_RC(FATAL_ERROR_INTERNAL);
    };

#undef DO_MARSHAL_ID
}
