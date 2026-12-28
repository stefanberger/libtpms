/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <libtpms/tpm_library.h>
#include <libtpms/tpm_error.h>
#include <libtpms/tpm_memory.h>

#define P638_SIZE 80
#define P256_SIZE 32
#define P521_SIZE 66

/* size of a TPMS_ECC_POINT and a TPM2B_ECC_POINT with coordinates of size s */
#define POINT_SIZE(s)   (2 + (s) + 2 + (s))
#define POINT2B_SIZE(s) (2 + POINT_SIZE(s))

#define TPM_ALG_SM2       0x1b
#define TPM_ALG_ECMQV     0x1d
#define TPM_ECC_NIST_P256 0x03
#define TPM_ECC_NIST_P521 0x05

/* x-coordinate of the generator of BN P638; the y-coordinate is 16 */
#define P638_GX \
    0x23, 0xff, 0xff, 0xfd, 0xc0, 0x00, 0x00, 0x0d, \
    0x7f, 0xff, 0xff, 0xb8, 0x00, 0x00, 0x01, 0xd3, \
    0xff, 0xff, 0xf9, 0x42, 0xd0, 0x00, 0x16, 0x5e, \
    0x3f, 0xff, 0x94, 0x87, 0x00, 0x00, 0xd5, 0x2f, \
    0xff, 0xfd, 0xd0, 0xe0, 0x00, 0x08, 0xde, 0x55, \
    0xc0, 0x00, 0x86, 0x52, 0x00, 0x21, 0xe5, 0x5b, \
    0xff, 0xff, 0xf5, 0x1f, 0xff, 0xf4, 0xeb, 0x80, \
    0x00, 0x00, 0x00, 0x4c, 0x80, 0x01, 0x5a, 0xcd, \
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xec, 0xe0, \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66

/* order of BN P638 */
static const unsigned char p638_n[P638_SIZE] = {
    0x23, 0xff, 0xff, 0xfd, 0xc0, 0x00, 0x00, 0x0d,
    0x7f, 0xff, 0xff, 0xb8, 0x00, 0x00, 0x01, 0xd3,
    0xff, 0xff, 0xf9, 0x42, 0xd0, 0x00, 0x16, 0x5e,
    0x3f, 0xff, 0x94, 0x87, 0x00, 0x00, 0xd5, 0x2f,
    0xff, 0xfd, 0xd0, 0xe0, 0x00, 0x08, 0xde, 0x55,
    0x60, 0x00, 0x86, 0x55, 0x00, 0x21, 0xe5, 0x55,
    0xff, 0xff, 0xf5, 0x4f, 0xff, 0xf4, 0xea, 0xc0,
    0x00, 0x00, 0x00, 0x49, 0x80, 0x01, 0x54, 0xd9,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xed, 0xa0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61
};

static unsigned char *rbuffer;
static uint32_t rlength;
static uint32_t rtotal;

static uint32_t get_uint32(const unsigned char *buffer)
{
    return ((uint32_t)buffer[0] << 24) | ((uint32_t)buffer[1] << 16) |
           ((uint32_t)buffer[2] << 8) | buffer[3];
}

static int run_command(const char *name, unsigned char *cmd, uint32_t cmdlen,
                       uint32_t min_rlength)
{
    TPM_RESULT res;
    uint32_t rc;

    /* set the size of the command */
    cmd[4] = cmdlen >> 8;
    cmd[5] = cmdlen;

    res = TPMLIB_Process(&rbuffer, &rlength, &rtotal, cmd, cmdlen);
    if (res) {
        fprintf(stderr, "TPMLIB_Process(%s) failed: 0x%02x\n", name, res);
        return 1;
    }
    if (rlength < 10) {
        fprintf(stderr, "%s: Response is too short: %u\n", name, rlength);
        return 1;
    }
    rc = get_uint32(&rbuffer[6]);
    if (rc) {
        fprintf(stderr, "%s failed: 0x%x\n", name, rc);
        return 1;
    }
    if (rlength < min_rlength) {
        fprintf(stderr, "%s: Expected at least %u bytes, but got %u.\n",
                name, min_rlength, rlength);
        return 1;
    }
    return 0;
}

/* a = a + b mod n for a, b < n */
static void add_mod_n(unsigned char *a, const unsigned char *b)
{
    int carry = 0;
    int i;

    for (i = P638_SIZE - 1; i >= 0; i--) {
        carry += a[i] + b[i];
        a[i] = carry;
        carry >>= 8;
    }
    /* n has 638 bits, so there is no carry */
    if (memcmp(a, p638_n, P638_SIZE) >= 0) {
        carry = 0;
        for (i = P638_SIZE - 1; i >= 0; i--) {
            carry = a[i] - p638_n[i] - carry;
            a[i] = carry;
            carry = carry < 0;
        }
    }
}

/*
 * The nonce of an SM2 signature must have the size of the order of the curve.
 * Use the private key 1, whose public key is the generator. The signature
 * s = (k - r * d) / (1 + d) mod n then gives the nonce k = 2 * s + r mod n.
 */
static int test_sm2_nonce(void)
{
    static const unsigned char zeros[7];
    unsigned char k[P638_SIZE];
    const unsigned char *r, *s;

    unsigned char load_external[] = {
        0x80, 0x01,
        0x00, 0x00, 0x00, 0x00, // length
        0x00, 0x00, 0x01, 0x67, // TPM_CC_LoadExternal
        0x00, 0x58,             // inPrivate size
        0x00, 0x23,             // TPM_ALG_ECC
        0x00, 0x00,             // authValue size
        0x00, 0x00,             // seedValue size
        0x00, 0x50,             // private key size
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x00, 0xb6,             // inPublic size
        0x00, 0x23,             // TPM_ALG_ECC
        0x00, 0x0b,             // TPM_ALG_SHA256
        0x00, 0x04, 0x00, 0x40, // sign, userWithAuth
        0x00, 0x00,             // authPolicy size
        0x00, 0x10,             // symmetric = TPM_ALG_NULL
        0x00, 0x10,             // scheme = TPM_ALG_NULL
        0x00, 0x11,             // TPM_ECC_BN_P638
        0x00, 0x10,             // kdf = TPM_ALG_NULL
        0x00, 0x50,             // x size
        P638_GX,
        0x00, 0x50,             // y size
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16,
        0x40, 0x00, 0x00, 0x07  // TPM_RH_NULL
    };
    unsigned char sign[] = {
        0x80, 0x02,
        0x00, 0x00, 0x00, 0x00, // length
        0x00, 0x00, 0x01, 0x5d, // TPM_CC_Sign
        0x00, 0x00, 0x00, 0x00, // key handle
        0x00, 0x00, 0x00, 0x09, // authorization size
        0x40, 0x00, 0x00, 0x09, // TPM_RS_PW
        0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x20,             // digest size
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x00, 0x1b,             // TPM_ALG_SM2
        0x00, 0x0b,             // TPM_ALG_SHA256
        0x80, 0x24,             // TPM_ST_HASHCHECK
        0x40, 0x00, 0x00, 0x07, // TPM_RH_NULL
        0x00, 0x00              // digest size
    };

    if (run_command("TPM2_LoadExternal", load_external, sizeof(load_external),
                    14))
        return 1;
    memcpy(&sign[10], &rbuffer[10], 4);

    /* header, parameter size, sigAlg, hash, size of r, r, size of s, s */
    if (run_command("TPM2_Sign", sign, sizeof(sign),
                    18 + 2 + P638_SIZE + 2 + P638_SIZE))
        return 1;
    if (rbuffer[19] != P638_SIZE || rbuffer[21 + P638_SIZE] != P638_SIZE) {
        fprintf(stderr, "Unexpected size of the SM2 signature\n");
        return 1;
    }
    r = &rbuffer[20];
    s = &rbuffer[22 + P638_SIZE];

    memcpy(k, s, sizeof(k));
    add_mod_n(k, s);
    add_mod_n(k, r);

    /* the upper 54 bits of a 638 bit nonce are not all 0 */
    if (!memcmp(k, zeros, sizeof(zeros))) {
        fprintf(stderr, "The nonce of the SM2 signature is too short\n");
        return 1;
    }

    printf("Passed test case for the size of the SM2 nonce\n");
    return 0;
}

/* Check for a TPM2B_ECC_POINT with coordinates of the given size */
static int is_point(const unsigned char *point, unsigned int size)
{
    return point[0] == 0 && point[1] == POINT_SIZE(size) &&
           point[2] == 0 && point[3] == size &&
           point[4 + size] == 0 && point[5 + size] == size;
}

/* One party of a two-phase key exchange */
struct party {
    unsigned char handle[4];
    unsigned char static_point[POINT2B_SIZE(P521_SIZE)];
    unsigned char ephemeral_point[POINT2B_SIZE(P521_SIZE)];
    unsigned char counter[2];
    unsigned char z[POINT2B_SIZE(P521_SIZE)];
};

/* Create the static key and the ephemeral key of a party */
static int create_party(struct party *party, unsigned char id,
                        unsigned char curve, unsigned int size)
{
    unsigned char create_primary[] = {
        0x80, 0x02,
        0x00, 0x00, 0x00, 0x00, // length
        0x00, 0x00, 0x01, 0x31, // TPM_CC_CreatePrimary
        0x40, 0x00, 0x00, 0x07, // TPM_RH_NULL
        0x00, 0x00, 0x00, 0x09, // authorization size
        0x40, 0x00, 0x00, 0x09, // TPM_RS_PW
        0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x04,             // inSensitive size
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x17,             // inPublic size
        0x00, 0x23,             // TPM_ALG_ECC
        0x00, 0x0b,             // TPM_ALG_SHA256
        0x00, 0x02, 0x00, 0x72, // decrypt, userWithAuth,
                                // sensitiveDataOrigin, fixedParent, fixedTPM
        0x00, 0x00,             // authPolicy size
        0x00, 0x10,             // symmetric = TPM_ALG_NULL
        0x00, 0x10,             // scheme = TPM_ALG_NULL
        0x00, curve,
        0x00, 0x10,             // kdf = TPM_ALG_NULL
        0x00, 0x01, id,         // x: gives each party a different key
        0x00, 0x00,             // y size
        0x00, 0x00,             // outsideInfo size
        0x00, 0x00, 0x00, 0x00  // creationPCR count
    };
    unsigned char ec_ephemeral[] = {
        0x80, 0x01,
        0x00, 0x00, 0x00, 0x00, // length
        0x00, 0x00, 0x01, 0x8e, // TPM_CC_EC_Ephemeral
        0x00, curve
    };

    /* header, handle, parameter size, outPublic up to the point, point */
    if (run_command("TPM2_CreatePrimary", create_primary,
                    sizeof(create_primary), 38 + POINT_SIZE(size)))
        return 1;
    memcpy(party->handle, &rbuffer[10], sizeof(party->handle));
    party->static_point[0] = 0;
    party->static_point[1] = POINT_SIZE(size);
    memcpy(&party->static_point[2], &rbuffer[38], POINT_SIZE(size));

    /* header, point, counter */
    if (run_command("TPM2_EC_Ephemeral", ec_ephemeral, sizeof(ec_ephemeral),
                    10 + POINT2B_SIZE(size) + 2))
        return 1;
    memcpy(party->ephemeral_point, &rbuffer[10], POINT2B_SIZE(size));
    memcpy(party->counter, &rbuffer[10 + POINT2B_SIZE(size)], 2);

    if (!is_point(party->static_point, size) ||
        !is_point(party->ephemeral_point, size)) {
        fprintf(stderr, "Unexpected size of an ECC point\n");
        return 1;
    }
    return 0;
}

/* Calculate Z for a party with the public points of its peer */
static int zgen_2phase(struct party *party, const struct party *peer,
                       unsigned char scheme, unsigned int size)
{
    unsigned char cmd[27 + 2 * POINT2B_SIZE(P521_SIZE) + 4] = {
        0x80, 0x02,
        0x00, 0x00, 0x00, 0x00, // length
        0x00, 0x00, 0x01, 0x8d, // TPM_CC_ZGen_2Phase
        0x00, 0x00, 0x00, 0x00, // key handle
        0x00, 0x00, 0x00, 0x09, // authorization size
        0x40, 0x00, 0x00, 0x09, // TPM_RS_PW
        0x00, 0x00, 0x00, 0x00, 0x00
        // inQsB, inQeB, inScheme and counter are set below
    };
    unsigned char *p = &cmd[27];

    memcpy(&cmd[10], party->handle, sizeof(party->handle));
    memcpy(p, peer->static_point, POINT2B_SIZE(size));
    p += POINT2B_SIZE(size);
    memcpy(p, peer->ephemeral_point, POINT2B_SIZE(size));
    p += POINT2B_SIZE(size);
    p[0] = 0x00;
    p[1] = scheme;
    memcpy(&p[2], party->counter, sizeof(party->counter));

    /* header, parameter size, outZ1 */
    if (run_command("TPM2_ZGen_2Phase", cmd, p + 4 - cmd,
                    14 + POINT2B_SIZE(size)))
        return 1;
    memcpy(party->z, &rbuffer[14], POINT2B_SIZE(size));
    if (!is_point(party->z, size)) {
        fprintf(stderr, "Unexpected size of outZ1\n");
        return 1;
    }
    return 0;
}

/* Remove the static key of a party from the TPM 2 */
static int flush_party(const struct party *party)
{
    unsigned char flush_context[] = {
        0x80, 0x01,
        0x00, 0x00, 0x00, 0x00, // length
        0x00, 0x00, 0x01, 0x65, // TPM_CC_FlushContext
        0x00, 0x00, 0x00, 0x00  // handle
    };

    memcpy(&flush_context[10], party->handle, sizeof(party->handle));

    return run_command("TPM2_FlushContext", flush_context,
                       sizeof(flush_context), 10);
}

/*
 * TPM2_ZGen_2Phase must not put the TPM 2 into failure mode and both parties
 * must get the same Z.
 */
static int test_zgen_2phase(const char *name, unsigned char scheme,
                            unsigned char curve, unsigned int size)
{
    struct party a, b;

    if (create_party(&a, 1, curve, size) || create_party(&b, 2, curve, size))
        return 1;
    if (!memcmp(a.static_point, b.static_point, POINT2B_SIZE(size))) {
        fprintf(stderr, "Both parties have the same static key\n");
        return 1;
    }
    if (zgen_2phase(&a, &b, scheme, size) || zgen_2phase(&b, &a, scheme, size))
        return 1;
    if (memcmp(a.z, b.z, POINT2B_SIZE(size))) {
        fprintf(stderr, "%s gives a different Z for each party\n", name);
        return 1;
    }
    if (flush_party(&a) || flush_party(&b))
        return 1;

    printf("Passed test case for TPM2_ZGen_2Phase with %s\n", name);
    return 0;
}

int main(void)
{
    unsigned char startup[] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00,
        0x01, 0x44, 0x00, 0x00
    };
    TPM_RESULT res;
    int ret = 1;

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

    if (run_command("TPM2_Startup", startup, sizeof(startup), 10))
        goto exit;

    /* run all to report all failures */
    ret = test_sm2_nonce();
    ret |= test_zgen_2phase("ECMQV", TPM_ALG_ECMQV, TPM_ECC_NIST_P256,
                            P256_SIZE);
    ret |= test_zgen_2phase("SM2", TPM_ALG_SM2, TPM_ECC_NIST_P521, P521_SIZE);

exit:
    TPMLIB_Terminate();
    TPM_Free(rbuffer);

    return ret;
}
