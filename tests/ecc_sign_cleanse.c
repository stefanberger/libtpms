/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Check that CryptoEcc_Sign() does not leave the private key, or values that
 * the private key can be computed from, in its stack frames.
 *
 * Each signature is made on a thread whose stack is owned by this test. The
 * thread copies the stack once the signing function has returned and the copy
 * is then searched for the secrets.
 */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "Tpm.h"
#include "private/CryptEcc.h"
#include "private/CryptEccMain_fp.h"

#include <libtpms/tpm_library.h>
#include <libtpms/tpm_error.h>
#include <libtpms/tpm_memory.h>

#define STACK_SIZE (1024 * 1024)
/* distance between the frames of the thread function and of CryptoEcc_Sign() */
#define PAD_SIZE   (64 * 1024)

static unsigned char *stack;
static unsigned char stack_copy[STACK_SIZE];

static OBJECT key;
static TPM2B_DIGEST digest;
static TPMT_ECC_SCHEME scheme;
static TPMT_SIGNATURE sig;
static TPM_RC sign_rc;

static void sign(void)
{
    sign_rc = CryptoEcc_Sign(&sig, &key, &digest, &scheme, NULL);
}

/* positive control: leave the private key on the stack */
static void leave_key(void)
{
    CRYPT_ECC_INITIALIZED(bnD, &key.sensitive.sensitive.ecc);

    sign_rc = CryptoMath_IsZero(bnD) ? TPM_RC_FAILURE : TPM_RC_SUCCESS;
}

/* positive control: leave only a TPM2B with the private key on the stack */
static void leave_key_2b(void)
{
    TPM2B_ECC_PARAMETER copy;

    sign_rc = MemoryCopy2B(&copy.b, &key.sensitive.sensitive.ecc.b,
                           sizeof(copy.t.buffer)) ? TPM_RC_SUCCESS
                                                  : TPM_RC_FAILURE;
}

static __attribute__((noinline)) void call_padded(void (*func)(void))
{
    volatile unsigned char pad[PAD_SIZE];

    pad[0] = 0;
    pad[PAD_SIZE - 1] = 0;
    func();
    pad[0] = 1; /* prevents a tail call */
}

static void *thread_main(void *arg)
{
    void (**func)(void) = arg;

    call_padded(*func);
    /* the frame of memcpy() only reaches into what was the padding */
    memcpy(stack_copy, stack, STACK_SIZE);

    return NULL;
}

static int run_on_own_stack(void (*func)(void))
{
    pthread_attr_t attr;
    pthread_t thread;
    int ret;

    memset(stack, 0, STACK_SIZE);

    if (pthread_attr_init(&attr))
        return 1;
    ret = pthread_attr_setstack(&attr, stack, STACK_SIZE) ||
          pthread_create(&thread, &attr, thread_main, &func) ||
          pthread_join(thread, NULL);
    pthread_attr_destroy(&attr);

    return ret;
}

static int find_bytes(const void *bytes, size_t len)
{
    size_t i;

    for (i = 0; i + len <= STACK_SIZE; i++) {
        if (!memcmp(&stack_copy[i], bytes, len))
            return 1;
    }
    return 0;
}

/* Search for a number in the format of a Crypt_Int and in that of a TPM2B */
static int find_secret(const Crypt_Int *bn)
{
    bigConst b = (bigConst)bn;
    BYTE buffer[2 * MAX_ECC_KEY_BYTES];
    NUMBYTES size = 0; /* do not pad with zeros */

    return find_bytes(b->d, b->size * sizeof(b->d[0])) ||
           !CryptoMath_IntToBytes(bn, buffer, &size) ||
           find_bytes(buffer, size);
}

static int check_secret(const char *name, const char *what, const Crypt_Int *bn)
{
    if (!find_secret(bn))
        return 0;
    fprintf(stderr, "%s: Found %s on the stack.\n", name, what);
    return 1;
}

static int test_sign(const char *name, TPM_ALG_ID alg, TPM_ECC_CURVE curve)
{
    const Crypt_Int *n = CryptoMath_CurveGetOrder(curve);
    TPM2B_ECC_PARAMETER commit_r;
    HASH_STATE state;
    TPM2B_DIGEST t;
    CRYPT_ECC_INITIALIZED(d, &key.sensitive.sensitive.ecc);
    CRYPT_ECC_INITIALIZED(e, &digest);
    CRYPT_ECC_NUM(r);
    CRYPT_ECC_NUM(s);
    CRYPT_ECC_NUM(k);
    CRYPT_ECC_NUM(rd);
    CRYPT_ECC_NUM(inv);
    CRYPT_INT_VAR(sum, 2 * MAX_ECC_KEY_BITS);
    int ret = 0;

    key.publicArea.type = TPM_ALG_ECC;
    key.publicArea.parameters.eccDetail.curveID = curve;
    if (CryptoEcc_PointMultiply(&key.publicArea.unique.ecc, curve, NULL,
                                &key.sensitive.sensitive.ecc, NULL, NULL)) {
        fprintf(stderr, "%s: Could not create the public key.\n", name);
        return 1;
    }

    memset(&sig, 0, sizeof(sig));
    /* the schemes share the layout of these structures */
    sig.sigAlg = alg;
    sig.signature.ecdsa.hash = TPM_ALG_SHA256;
    scheme.scheme = alg;
    scheme.details.ecdsa.hashAlg = TPM_ALG_SHA256;
    if (alg == TPM_ALG_ECDAA) {
        scheme.details.ecdaa.count = CryptoEcc_Commit();
        if (!CryptoEcc_GenerateR(&commit_r, &scheme.details.ecdaa.count, curve,
                                 &key.name)) {
            fprintf(stderr, "%s: Could not get the commit value.\n", name);
            return 1;
        }
    }

    if (run_on_own_stack(sign)) {
        fprintf(stderr, "%s: Could not run the thread.\n", name);
        return 1;
    }
    if (sign_rc) {
        fprintf(stderr, "%s: CryptoEcc_Sign() failed: 0x%x\n", name, sign_rc);
        return 1;
    }

    CryptoMath_IntFrom2B(r, &sig.signature.ecdsa.signatureR.b);
    CryptoMath_IntFrom2B(s, &sig.signature.ecdsa.signatureS.b);
    if (alg == TPM_ALG_ECDAA) {
        /* the value that is multiplied with d is H(nonceK || digest) */
        t.t.size = CryptoHash_HashStart(&state, TPM_ALG_SHA256);
        CryptoCommon_DigestUpdate2B(&state, &sig.signature.ecdaa.signatureR.b);
        CryptoCommon_DigestUpdate2B(&state, &digest.b);
        CryptoCommon_HashEnd2B(&state, &t.b);
        CryptoMath_IntFrom2B(r, &t.b);
        CryptoMath_Mod(r, n);
    } else if (CryptoEcc_ValidateSignature(&sig, &key, &digest)) {
        fprintf(stderr, "%s: The signature is not valid.\n", name);
        return 1;
    }

    /* compute the nonce k from the signature and the private key */
    CryptoMath_ModMult(rd, r, d, n);
    switch (alg) {
    case TPM_ALG_ECDSA: /* k = s^-1 * (e + r * d) */
        CryptoMath_ModInverse(inv, s, n);
        CryptoMath_Add(sum, e, rd);
        CryptoMath_ModMult(k, inv, sum, n);
        CryptoMath_ModInverse(inv, k, n);
        ret |= check_secret(name, "k^-1", inv);
        break;
    case TPM_ALG_SM2:   /* k = s * (1 + d) + r * d */
        CryptoMath_AddWord(sum, d, 1);
        CryptoMath_ModInverse(inv, sum, n);
        ret |= check_secret(name, "(1 + d)^-1", inv);
        CryptoMath_ModMult(k, s, sum, n);
        CryptoMath_Add(k, k, rd);
        CryptoMath_Mod(k, n);
        break;
    default:            /* k = s - r * d */
        CryptoMath_Subtract(k, n, rd);
        CryptoMath_Add(k, k, s);
        CryptoMath_Mod(k, n);
        CryptoMath_Multiply(sum, r, d);
        CryptoMath_Add(sum, sum, k);
        ret |= check_secret(name, "k + r * d", sum);
        break;
    }
    if (alg == TPM_ALG_ECDAA) {
        CryptoMath_IntFrom2B(inv, &commit_r.b);
        if (CryptoMath_UnsignedCmp(k, inv)) {
            fprintf(stderr, "%s: The signature is not valid.\n", name);
            return 1;
        }
    }
    ret |= check_secret(name, "k", k);
    /* used instead of k if the order does not end at a byte boundary */
    CryptoMath_Add(sum, k, n);
    ret |= check_secret(name, "k + order", sum);
    ret |= check_secret(name, "the private key", d);

    return ret;
}

static int test_control(const char *what, void (*func)(void))
{
    CRYPT_ECC_INITIALIZED(d, &key.sensitive.sensitive.ecc);

    if (run_on_own_stack(func) || sign_rc || !find_secret(d)) {
        fprintf(stderr, "The search did not find a %s left on the stack.\n",
                what);
        return 1;
    }
    return 0;
}

int main(void)
{
    unsigned char tpm2_startup[] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00,
        0x01, 0x44, 0x00, 0x00
    };
    unsigned char *rbuffer = NULL;
    uint32_t rlength;
    uint32_t rtotal = 0;
    void *ptr = NULL;
    TPM_RESULT res;
    size_t i;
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

    res = TPMLIB_Process(&rbuffer, &rlength, &rtotal,
                         tpm2_startup, sizeof(tpm2_startup));
    if (res) {
        fprintf(stderr, "TPMLIB_Process(Startup) failed: 0x%02x\n", res);
        goto exit;
    }

    if (posix_memalign(&ptr, sysconf(_SC_PAGESIZE), STACK_SIZE)) {
        fprintf(stderr, "Out of memory.\n");
        goto exit;
    }
    stack = ptr;

    key.sensitive.sensitive.ecc.t.size = 32;
    digest.t.size = 32;
    for (i = 0; i < 32; i++) {
        key.sensitive.sensitive.ecc.t.buffer[i] = 0x11 + 7 * i;
        digest.t.buffer[i] = 0x5a;
    }

    ret = test_control("Crypt_Int", leave_key);
    ret |= test_control("TPM2B", leave_key_2b);
    ret |= test_sign("ECDSA", TPM_ALG_ECDSA, TPM_ECC_NIST_P256);
    ret |= test_sign("ECDAA", TPM_ALG_ECDAA, TPM_ECC_NIST_P256);
    ret |= test_sign("SM2", TPM_ALG_SM2, TPM_ECC_SM2_P256);
    ret |= test_sign("SM2 with P521", TPM_ALG_SM2, TPM_ECC_NIST_P521);
    ret |= test_sign("ECSCHNORR", TPM_ALG_ECSCHNORR, TPM_ECC_NIST_P256);

    if (!ret)
        fprintf(stdout, "OK\n");

exit:
    TPMLIB_Terminate();
    TPM_Free(rbuffer);
    free(ptr);

    return ret;
}
