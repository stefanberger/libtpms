// SPDX-License-Identifier: BSD-2-Clause


#include "Tpm.h"

//** Functions
//*** TpmSwapBufferEndian()
// This function swaps the endian format of the buffer.
void TpmSwapBufferEndian(BYTE*  buffer,    // IN/OUT: buffer to swap
                         size_t byteCount  // IN: number of bytes to swap
)
{
    pAssert(buffer);
    pAssert(byteCount % RADIX_BYTES == 0);

    for(size_t i = 0; i < byteCount / 2; i++)
    {
        BYTE temp                 = buffer[i];
        buffer[i]                 = buffer[byteCount - 1 - i];
        buffer[byteCount - 1 - i] = temp;
    }
}
