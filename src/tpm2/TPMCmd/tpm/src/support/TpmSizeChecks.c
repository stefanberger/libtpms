// SPDX-License-Identifier: BSD-2-Clause

//** Includes, Defines, and Types
#include "Tpm.h"
#include <stdio.h>
#include <assert.h>
#include "Marshal.h"
#include "DispatchID.h"
#include "Commands.h"

#if RUNTIME_SIZE_CHECKS

#  if DEBUG
static int once = 0;
#  endif

//** TpmSizeChecks()
// This function is used during the development process to make sure that the
// vendor-specific values result in a consistent implementation. When possible,
// the code contains #if to do compile-time checks. However, in some cases, the
// values require the use of "sizeof()" and that can't be used in an #if.
BOOL TpmSizeChecks(void)
{
    BOOL PASS = TRUE;

#  if DEBUG
    //
    if(once++ != 0)
        return 1;

#    if ALG_ECC
    {
        // This is just to allow simple access to the ecc curve data during debug
        const TPM_ECC_CURVE_METADATA* ecc = CryptoEcc_GetParametersByCurveId(3);
        if(ecc == NULL)
            ecc = NULL;
    }
#    endif  // ALG_ECC
    {
        UINT32 maxAsymSecurityStrength  = MAX_ASYM_SECURITY_STRENGTH;
        UINT32 maxHashSecurityStrength  = MAX_HASH_SECURITY_STRENGTH;
        UINT32 maxSymSecurityStrength   = MAX_SYM_SECURITY_STRENGTH;
        UINT32 maxSecurityStrengthBits  = MAX_SECURITY_STRENGTH_BITS;
        UINT32 proofSize                = PROOF_SIZE;
        UINT32 compliantProofSize       = COMPLIANT_PROOF_SIZE;
        UINT32 compliantPrimarySeedSize = COMPLIANT_PRIMARY_SEED_SIZE;
        UINT32 primarySeedSize          = PRIMARY_SEED_SIZE;

        UINT32 cmacState                = sizeof(tpmCmacState_t);
        UINT32 hashState                = sizeof(HASH_STATE);
        NOT_REFERENCED(cmacState);
        NOT_REFERENCED(hashState);
        NOT_REFERENCED(maxAsymSecurityStrength);
        NOT_REFERENCED(maxHashSecurityStrength);
        NOT_REFERENCED(maxSymSecurityStrength);
        NOT_REFERENCED(maxSecurityStrengthBits);
        NOT_REFERENCED(proofSize);
        NOT_REFERENCED(compliantProofSize);
        NOT_REFERENCED(compliantPrimarySeedSize);
        NOT_REFERENCED(primarySeedSize);

#    if ALG_RSA
        {
            TPMT_SENSITIVE* p;
            // This assignment keeps compiler from complaining about a conditional
            // comparison being between two constants
            size_t max_rsa_key_bytes = MAX_RSA_KEY_BYTES;
#      if CRT_FORMAT_RSA
            const UINT16 divisor = 5;
#      else
            const UINT16 divisor = 4;
#      endif
            if((max_rsa_key_bytes / 2)
               != (sizeof(p->sensitive.rsa.t.buffer) / divisor))
            {
                TPM_DEBUG_PRINT("Sensitive part of TPMT_SENSITIVE is undersized. "
                                "May be "
                                "caused"
                                " by use of wrong version of Part 2.\n");
                PASS = FALSE;
            }
        }
#    endif  // ALG_RSA

        TPM_DEBUG_PRINTF("Size of OBJECT = %zu\n", sizeof(OBJECT));
        TPM_DEBUG_PRINTF("Size of components in TPMT_SENSITIVE = %zu\n",
                         sizeof(TPMT_SENSITIVE));
        TPM_DEBUG_PRINTF("    TPMI_ALG_PUBLIC                 %zu\n",
                         sizeof(TPMI_ALG_PUBLIC));
        TPM_DEBUG_PRINTF("    TPM2B_AUTH                      %zu\n",
                         sizeof(TPM2B_AUTH));
        TPM_DEBUG_PRINTF("    TPM2B_DIGEST                    %zu\n",
                         sizeof(TPM2B_DIGEST));
        TPM_DEBUG_PRINTF("    TPMU_SENSITIVE_COMPOSITE        %zu\n",
                         sizeof(TPMU_SENSITIVE_COMPOSITE));
    }
    // Make sure that the size of the context blob is large enough for the largest
    // context
    // TPMS_CONTEXT_DATA contains two TPM2B values. That is not how this is
    // implemented. Rather, the size field of the TPM2B_CONTEXT_DATA is used to
    // determine the amount of data in the encrypted data. That part is not
    // independently sized. This makes the actual size 2 bytes smaller than
    // calculated using Part 2. Since this is opaque to the caller, it is not
    // necessary to fix. The actual size is returned by TPM2_GetCapabilties().

    // Initialize output handle.  At the end of command action, the output
    // handle of an object will be replaced, while the output handle
    // for a session will be the same as input

    // Get the size of fingerprint in context blob.  The sequence value in
    // TPMS_CONTEXT structure is used as the fingerprint
    {
        UINT32 fingerprintSize = sizeof(UINT64);
        UINT32 integritySize =
            sizeof(UINT16)
            + CryptoCommon_HashGetDigestSize(CONTEXT_INTEGRITY_HASH_ALG);
        UINT32 biggestObject =
            MAX(MAX(sizeof(HASH_OBJECT), sizeof(OBJECT)), sizeof(SESSION));
        UINT32 biggestContext = fingerprintSize + integritySize + biggestObject;

        // round required size up to nearest 8 byte boundary.
        biggestContext = 8 * ((biggestContext + 7) / 8);

        if(MAX_CONTEXT_SIZE < biggestContext)
        {
            TPM_DEBUG_PRINTF("MAX_CONTEXT_SIZE needs to be increased to at least %d "
                             "(%d)\n",
                             biggestContext,
                             MAX_CONTEXT_SIZE);
            PASS = FALSE;
        }
        else if(MAX_CONTEXT_SIZE > biggestContext)
        {
            TPM_DEBUG_PRINTF("MAX_CONTEXT_SIZE can be reduced to %d (%d)\n",
                             biggestContext,
                             MAX_CONTEXT_SIZE);
        }
    }
    {
        union u
        {
            TPMA_OBJECT attributes;
            UINT32      uint32Value;
        } u;
        // these are defined so that compiler doesn't complain about conditional
        // expressions comparing two constants.
        int aSize     = sizeof(u.attributes);
        int uSize     = sizeof(u.uint32Value);
        u.uint32Value = 0;
        SET_ATTRIBUTE(u.attributes, TPMA_OBJECT, fixedTPM);
        if(u.uint32Value != 2)
        {
            TPM_DEBUG_PRINT("The bit allocation in a TPMA_OBJECT is not as "
                            "expected");
            PASS = FALSE;
        }
        if(aSize != uSize)  // comparison of two sizeof() values annoys compiler
        {
            TPM_DEBUG_PRINT("A TPMA_OBJECT is not the expected size.");
            PASS = FALSE;
        }
    }
#    if ACT_SUPPORT
    // Check that the platorm implementes each of the ACT that the TPM thinks are
    // present
    {
        uint32_t act;
        for(act = 0; act < 16; act++)
        {
            switch(act)
            {
                FOR_EACH_ACT(CASE_ACT_NUMBER)
                if(!_plat__ACT_GetImplemented(act))
                {
                    TPM_DEBUG_PRINTF(
                        "TPM_RH_ACT_%1X is not implemented by platform\n", act);
                    PASS = FALSE;
                }
                FALLTHROUGH;
                default:
                    break;
            }
        }
    }
#    endif  // ACT_SUPPORT
    {
        // Had a problem with the macros coming up with some bad values. Make sure
        // the size is rational
        int t = MAX_DIGEST_SIZE;
        if(t < 20)
        {
            TPM_DEBUG_PRINTF("Check the MAX_DIGEST_SIZE computation (%d)",
                             MAX_DIGEST_SIZE);
            PASS = FALSE;
        }
    }
    // The action IO buffer is shared between the _In and _Out structures for
    // each command. Check that there is no command that would overflow it.
    {
#    define next_multiple_of_8(x) (((x + 7) / 8) * 8)

#    define DO_DISPATCH_ID(_id_)                                                  \
        if(next_multiple_of_8(sizeof(_id_##_In))                                  \
               + next_multiple_of_8(sizeof(_id_##_Out))                           \
           > (8 * ACTION_IO_BUFFER_UINT64_COUNT))                                 \
        {                                                                         \
            TPM_DEBUG_PRINTF(                                                     \
                "sizeof(%s) (%d) + sizeof(%s) (%d) = %d, "                        \
                "but ACTION_IO_BUFFER_UINT64_COUNT * 8 is only %d\n",             \
                LIB_QUOTE(_id_##_In),                                             \
                          next_multiple_of_8(sizeof(_id_##_In)),                  \
                          LIB_QUOTE(_id_##_Out),                                  \
                                    next_multiple_of_8(sizeof(_id_##_Out)),       \
                                    next_multiple_of_8(sizeof(_id_##_In))         \
                                        + next_multiple_of_8(sizeof(_id_##_Out)), \
                                    ACTION_IO_BUFFER_UINT64_COUNT * 8);           \
            PASS = FALSE;                                                         \
        }
        // Run the above macro for every enabled command.
        DISPATCH_ID_VALUES
#    undef DO_DISPATCH_ID
    }
    // Check that none of the MAX_CAPs are less than 1.
    {
        if(MAX_CAP_ALGS < 1)
        {
            TPM_DEBUG_PRINTF("MAX_CAP_ALGS is %d.\n", MAX_CAP_ALGS);
            PASS = FALSE;
        }
        if(MAX_CAP_HANDLES < 1)
        {
            TPM_DEBUG_PRINTF("MAX_CAP_HANDLES is %d.\n", MAX_CAP_HANDLES);
            PASS = FALSE;
        }
        if(MAX_CAP_CC < 1)
        {
            TPM_DEBUG_PRINTF("MAX_CAP_CC is %d.\n", MAX_CAP_CC);
            PASS = FALSE;
        }
        if(MAX_TPM_PROPERTIES < 1)
        {
            TPM_DEBUG_PRINTF("MAX_TPM_PROPERTIES is %d.\n", MAX_TPM_PROPERTIES);
            PASS = FALSE;
        }
        if(MAX_PCR_PROPERTIES < 1)
        {
            TPM_DEBUG_PRINTF("MAX_PCR_PROPERTIES is %d.\n", MAX_PCR_PROPERTIES);
            PASS = FALSE;
        }
        if(MAX_ECC_CURVES < 1)
        {
            TPM_DEBUG_PRINTF("MAX_ECC_CURVES is %d.\n", MAX_ECC_CURVES);
            PASS = FALSE;
        }
        if(MAX_TAGGED_POLICIES < 1)
        {
            TPM_DEBUG_PRINTF("MAX_TAGGED_POLICIES is %d.\n", MAX_TAGGED_POLICIES);
            PASS = FALSE;
        }
        if(MAX_ACT_DATA < 1)
        {
            TPM_DEBUG_PRINTF("MAX_ACT_DATA is %d.\n", MAX_ACT_DATA);
            PASS = FALSE;
        }
#    if SEC_CHANNEL_SUPPORT
        if(MAX_PUB_KEYS < 1)
        {
            TPM_DEBUG_PRINTF("MAX_PUB_KEYS is %d.\n", MAX_PUB_KEYS);
            PASS = FALSE;
        }
        if(MAX_SPDM_SESS_INFO < 1)
        {
            TPM_DEBUG_PRINTF("MAX_SPDM_SESS_INFO is %d.\n", MAX_SPDM_SESS_INFO);
            PASS = FALSE;
        }
#    endif  // SEC_CHANNEL_SUPPORT
    }
#  endif  // DEBUG
    return (PASS);
}

#endif  // RUNTIME_SIZE_CHECKS
