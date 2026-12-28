/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libtpms/tpm_library.h>
#include <libtpms/tpm_error.h>
#include <libtpms/tpm_memory.h>

/* NV_HEADER of PERSISTENT_DATA: version = 4, magic, min_version = 4 */
static const unsigned char header[] = {
    0x00, 0x04, 0x12, 0x21, 0x34, 0x43, 0x00, 0x04
};

/*
 * Test cases derived from fuzzing TPMLIB_SetState():
 *
 * PERSISTENT_DATA with version 5 holds the ppList and auditCommands bit arrays
 * as they are, so a bit can be set for a command code that does not exist. The
 * default profile writes the state with version 4, where such a command code
 * cannot be represented.
 */
static const struct {
    const char    *name;
    unsigned char  array[16]; /* size of array and array in the initial state */
} testcases[] = {
    {
        .name = "ppList",
        .array = { 0x00, 0x0e, 0x00, 0x20 },
    }, {
        .name = "auditCommands",
        .array = { 0x00, 0x0e, 0x00, 0x00, 0x00, 0x80 },
    }
};

static unsigned char *find(unsigned char *buffer, size_t buflen,
                           const unsigned char *pattern, size_t patternlen)
{
    size_t i;

    for (i = 0; i + patternlen <= buflen; i++) {
        if (!memcmp(&buffer[i], pattern, patternlen))
            return &buffer[i];
    }
    return NULL;
}

static int run_test(const unsigned char *state, uint32_t statelen, size_t idx)
{
    unsigned char *buffer, *hdr, *array;
    unsigned char *newstate = NULL;
    uint32_t newstatelen = 0;
    TPM_RESULT res;
    int ret = 1;

    buffer = malloc(statelen);
    if (!buffer) {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }
    memcpy(buffer, state, statelen);

    hdr = find(buffer, statelen, header, sizeof(header));
    array = find(buffer, statelen, testcases[idx].array,
                 sizeof(testcases[idx].array));
    if (!hdr || !array) {
        fprintf(stderr, "Could not find PERSISTENT_DATA header or %s\n",
                testcases[idx].name);
        goto exit;
    }

    hdr[1] = 5;
    /* set the bit of command code 0x175 = 0x11f + 86, which does not exist */
    array[2 + 86 / 8] |= 1 << (86 % 8);

    res = TPMLIB_SetState(TPMLIB_STATE_PERMANENT, buffer, statelen);
    if (res) {
        fprintf(stderr, "TPMLIB_SetState() failed: 0x%02x\n", res);
        goto exit;
    }

    res = TPMLIB_MainInit();
    if (res) {
        fprintf(stderr, "TPMLIB_MainInit() with modified %s failed: 0x%02x\n",
                testcases[idx].name, res);
        goto exit;
    }

    /* write the state with version 4 again */
    res = TPMLIB_GetState(TPMLIB_STATE_PERMANENT, &newstate, &newstatelen);
    if (res) {
        fprintf(stderr, "TPMLIB_GetState() with modified %s failed: 0x%02x\n",
                testcases[idx].name, res);
        goto exit;
    }
    if (!find(newstate, newstatelen, header, sizeof(header))) {
        fprintf(stderr, "PERSISTENT_DATA was not written with version 4\n");
        goto exit;
    }

    printf("Passed test case with modified %s\n", testcases[idx].name);
    ret = 0;

exit:
    TPMLIB_Terminate();
    TPM_Free(newstate);
    free(buffer);

    return ret;
}

int main(void)
{
    unsigned char *state = NULL;
    uint32_t statelen = 0;
    TPM_RESULT res;
    int ret = 1;
    size_t i;

    res = TPMLIB_ChooseTPMVersion(TPMLIB_TPM_VERSION_2);
    if (res) {
        fprintf(stderr, "TPMLIB_ChooseTPMVersion() failed: 0x%02x\n", res);
        goto exit;
    }

    res = TPMLIB_MainInit();
    if (res) {
        fprintf(stderr, "TPMLIB_MainInit() failed: 0x%02x\n", res);
        goto exit;
    }

    res = TPMLIB_GetState(TPMLIB_STATE_PERMANENT, &state, &statelen);
    TPMLIB_Terminate();
    if (res) {
        fprintf(stderr, "TPMLIB_GetState() failed: 0x%02x\n", res);
        goto exit;
    }

    for (i = 0; i < sizeof(testcases) / sizeof(testcases[0]); i++) {
        if (run_test(state, statelen, i))
            goto exit;
    }

    ret = 0;

exit:
    TPM_Free(state);

    return ret;
}
