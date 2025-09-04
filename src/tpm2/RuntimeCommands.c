// SPDX-License-Identifier: BSD-2-Clause

// (c) Copyright IBM Corporation, 2022

#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>

#include "Tpm.h"
#include "tpm_library_intern.h"

#if VENDOR_COMMAND_COUNT != 0
# error Vendor commands not supported
#endif

#define CMD_SEPARATOR_STR ","

/* the following assert must never change */
MUST_BE(TPM_CC_FIRST == TPM_CC_NV_UndefineSpaceSpecial);

/* List of supported commands sorted by command codes.
 * Commands can be disabled that are optional or recommended in automotive
 * thin profile.
 */
static const struct {
    const char *name;
    BOOL        canBeDisabled;
    UINT16      stateFormatLevel;
} s_CommandProperties[NUM_ENTRIES_COMMAND_PROPERTIES] = {
#define COMMAND(NAME, CAN_BE_DISABLED, SFL) \
    [ CcToIdx(TPM_CC_ ## NAME) ] = { .name = CC_ ## NAME ? STRINGIFY(NAME) : NULL, \
                                     .canBeDisabled = CAN_BE_DISABLED, \
                                     .stateFormatLevel = SFL }
    COMMAND(NV_UndefineSpaceSpecial, true, 1),
    COMMAND(EvictControl, false, 1),
    COMMAND(HierarchyControl, true, 1),
    COMMAND(NV_UndefineSpace, true, 1),
    COMMAND(ChangeEPS, true, 1),
    COMMAND(ChangePPS, true, 1),
    COMMAND(Clear, true, 1),
    COMMAND(ClearControl, true, 1),
    COMMAND(ClockSet, true, 1),
    COMMAND(HierarchyChangeAuth, false, 1),
    COMMAND(NV_DefineSpace, true, 1),
    COMMAND(PCR_Allocate, false, 1), // swtpm_setup needs it
    COMMAND(PCR_SetAuthPolicy, true, 1),
    COMMAND(PP_Commands, true, 1),
    COMMAND(SetPrimaryPolicy, true, 1),
    COMMAND(FieldUpgradeStart, true, 0), // not supported
    COMMAND(ClockRateAdjust, true, 1),
    COMMAND(CreatePrimary, false, 1),
    COMMAND(NV_GlobalWriteLock, true, 1),
    COMMAND(GetCommandAuditDigest, true, 1),
    COMMAND(NV_Increment, true, 1),
    COMMAND(NV_SetBits, true, 1),
    COMMAND(NV_Extend, true, 1),
    COMMAND(NV_Write, true, 1),
    COMMAND(NV_WriteLock, true, 1),
    COMMAND(DictionaryAttackLockReset, true, 1),
    COMMAND(DictionaryAttackParameters, true, 1),
    COMMAND(NV_ChangeAuth, true, 1),
    COMMAND(PCR_Event, false, 1),
    COMMAND(PCR_Reset, true, 1),
    COMMAND(SequenceComplete, true, 1),
    COMMAND(SetAlgorithmSet, true, 1),
    COMMAND(SetCommandCodeAuditStatus, true, 1),
    COMMAND(FieldUpgradeData, true, 0), // not supported
    COMMAND(IncrementalSelfTest, true, 1),
    COMMAND(SelfTest, false, 1),
    COMMAND(Startup, false, 1),
    COMMAND(Shutdown, false, 1),
    COMMAND(StirRandom, true, 1),
    COMMAND(ActivateCredential, true, 1),
    COMMAND(Certify, false, 1),
    COMMAND(PolicyNV, true, 1),
    COMMAND(CertifyCreation, true, 1),
    COMMAND(Duplicate, true, 1),
    COMMAND(GetTime, true, 1),
    COMMAND(GetSessionAuditDigest, true, 1),
    COMMAND(NV_Read, false, 1),
    COMMAND(NV_ReadLock, true, 1),
    COMMAND(ObjectChangeAuth, true, 1),
    COMMAND(PolicySecret, true, 1),
    COMMAND(Rewrap, true, 1),
    COMMAND(Create, false, 1),
    COMMAND(ECDH_ZGen, true, 1),
    COMMAND(MAC, true, 1),
    /* HMAC is same as MAC */
    COMMAND(Import, false, 1),
    COMMAND(Load, false, 1),
    COMMAND(Quote, false, 1),
    COMMAND(RSA_Decrypt, true, 1),
    COMMAND(MAC_Start, true, 1),
    /* HMAC_start is same as MAC_Start */
    COMMAND(SequenceUpdate, false, 1),
    COMMAND(Sign, true, 1),
    COMMAND(Unseal, true, 1),
    COMMAND(PolicySigned, true, 1),
    COMMAND(ContextLoad, true, 1),
    COMMAND(ContextSave, true, 1),
    COMMAND(ECDH_KeyGen, true, 1),
    COMMAND(EncryptDecrypt, true, 1),
    COMMAND(FlushContext, false, 1),
    COMMAND(LoadExternal, true, 1),
    COMMAND(MakeCredential, true, 1),
    COMMAND(NV_ReadPublic, false, 1),
    COMMAND(PolicyAuthorize, true, 1),
    COMMAND(PolicyAuthValue, true, 1),
    COMMAND(PolicyCommandCode, true, 1),
    COMMAND(PolicyCounterTimer, true, 1),
    COMMAND(PolicyCpHash, true, 1),
    COMMAND(PolicyLocality, true, 1),
    COMMAND(PolicyNameHash, true, 1),
    COMMAND(PolicyOR, true, 1),
    COMMAND(PolicyTicket, true, 1),
    COMMAND(ReadPublic, false, 1),
    COMMAND(RSA_Encrypt, true, 1),
    COMMAND(StartAuthSession, false, 1),
    COMMAND(VerifySignature, true, 1),
    COMMAND(ECC_Parameters, true, 1),
    COMMAND(FirmwareRead, true, 0),
    COMMAND(GetCapability, false, 1),
    COMMAND(GetRandom, true, 1),
    COMMAND(GetTestResult, false, 1),
    COMMAND(Hash, false, 1),
    COMMAND(PCR_Read, false, 1),
    COMMAND(PolicyPCR, true, 1),
    COMMAND(PolicyRestart, true, 1),
    COMMAND(ReadClock, true, 1),
    COMMAND(PCR_Extend, false, 1),
    COMMAND(PCR_SetAuthValue, true, 1),
    COMMAND(NV_Certify, true, 1),
    COMMAND(EventSequenceComplete, false, 1),
    COMMAND(HashSequenceStart, false, 1),
    COMMAND(PolicyPhysicalPresence, true, 1),
    COMMAND(PolicyDuplicationSelect, true, 1),
    COMMAND(PolicyGetDigest, true, 1),
    COMMAND(TestParms, true, 1),
    COMMAND(Commit, true, 1),
    COMMAND(PolicyPassword, true, 1),
    COMMAND(ZGen_2Phase, true, 1),
    COMMAND(EC_Ephemeral, true, 1),
    COMMAND(PolicyNvWritten, true, 1),
    COMMAND(PolicyTemplate, true, 1),
    COMMAND(CreateLoaded, true, 1),
    COMMAND(PolicyAuthorizeNV, true, 1),
    COMMAND(EncryptDecrypt2, true, 1),
    COMMAND(CertifyX509, true, 1),
    COMMAND(ACT_SetTimeout, true, 0), // not supported
    COMMAND(ECC_Encrypt, true, 3),
    COMMAND(ECC_Decrypt, true, 3),
    COMMAND(PolicyCapability, true, 5),
    COMMAND(PolicyParameters, true, 5),
    COMMAND(NV_DefineSpace2, true, 0), // not supported
    COMMAND(NV_ReadPublic2, true, 0), // not supported
    COMMAND(SetCapability, true, 0), // not supported
    COMMAND(ReadOnlyControl, true, 0), // not supported
    COMMAND(PolicyTransportSPDM, true, 0), // not supported
    COMMAND(SignVerifySequenceStart, true, 0), // not supported
    COMMAND(VerifySequenceComplete, true, 0), // not supported
    COMMAND(SignSequenceComplete, true, 0), // not supported
    COMMAND(VerifyDigestSignature, true, 0), // not supported
    COMMAND(SignDigest, true, 0), // not supported
    COMMAND(Encapsulate, true, 0), // not supported
    COMMAND(Decapsulate, true, 0), // not supported
    /* all new commands added here MUST have CAN_BE_DISABLE = true */
#undef COMMAND
};
MUST_BE(TPM_CC_LAST == TPM_CC_Decapsulate); /* force update of above list when new commands added */

static void
RuntimeCommandsEnableAllCommands(struct RuntimeCommands *RuntimeCommands,
				 unsigned int            maxStateFormatLevel)
{
    COMMAND_INDEX commandIndex;

    assert(maxStateFormatLevel >= 1);

    MemorySet(RuntimeCommands->enabledCommandsByIdx, 0 ,
              sizeof(RuntimeCommands->enabledCommandsByIdx));

    for (commandIndex = 0; commandIndex < ARRAY_SIZE(s_CommandProperties); commandIndex++) {
	/* skip over unsupported commands or those exceeding the max. stateFormatLevel */
	if (!s_CommandProperties[commandIndex].name ||
	    s_CommandProperties[commandIndex].stateFormatLevel > maxStateFormatLevel)
	    continue;
	SET_BIT(commandIndex, RuntimeCommands->enabledCommandsByIdx);
    }
}

LIB_EXPORT void
RuntimeCommandsInit(struct RuntimeCommands *RuntimeCommands)
{
    MemorySet(RuntimeCommands, 0, sizeof(*RuntimeCommands));
}

LIB_EXPORT void
RuntimeCommandsFree(struct RuntimeCommands *RuntimeCommands)
{
    free(RuntimeCommands->commandsProfile);
    RuntimeCommands->commandsProfile = NULL;
}

/* Set the default profile with all commands enabled */
static void
RuntimeCommandsSetDefault(struct RuntimeCommands *RuntimeCommands,
			  unsigned int            maxStateFormatLevel)
{
    RuntimeCommandsFree(RuntimeCommands);
    RuntimeCommandsInit(RuntimeCommands);
    RuntimeCommandsEnableAllCommands(RuntimeCommands, maxStateFormatLevel);
}

/* Parse a range of command codes or a single command code. The character following
 * the parse input must either ',' or NUL.
 */
static int
parseRange(const char *buffer,
	   TPM_CC *commandCodeLo, TPM_CC *commandCodeHi)
{
    char *endptr;
    unsigned long v;

    errno = 0;
    v = strtoul(buffer, &endptr, 0);
    if (errno != 0)
	return -1;
    if (v > UINT32_MAX)
	return -1;
    *commandCodeLo = v;

    if (endptr[0] == '-') {
	errno = 0;
	v = strtoul(&endptr[1], &endptr, 0);
	if (errno != 0)
	    return -1;
	if (v > UINT32_MAX)
	    return -1;
	*commandCodeHi = v;
    } else {
	*commandCodeHi = *commandCodeLo;
    }

    if (endptr[0] != ',' && endptr[0] != '\0')
	return -1;

    return 0;
}

/* Set the given profile and runtime-enable the given commands. A NULL pointer
 * for the profile command sets the default profile which enables all commands.
 *
 * Only if filterByMaxSFL is 'true', then this function may modify the
 * newProfile by filtering-out commands that exceed the given
 * maxStateFormatLevel and generate a string with only the commands that are
 * valid for the maxStateFormatLevel. If filterByMaxSFL is 'false' then this
 * function returns with an error code if any of the commands in the newProfile
 * exceed the maxStateFormatLevel.
 *
 * This function will adjust the stateFormatLevel to the number required for the
 * given algorithms and key sizes.
 */
LIB_EXPORT
TPM_RC
RuntimeCommandsSetProfile(struct RuntimeCommands *RuntimeCommands,
			  char			 **newProfile,		// IN/OUT: comma-separated list of command codes and ranges
			  unsigned int           *stateFormatLevel,	// IN/OUT: stateFormatLevel
			  unsigned int            maxStateFormatLevel,	// IN: maximum stateFormatLevel
			  bool			  filterByMaxSFL
			  )
{
    TPM_CC commandCodeLo, commandCodeHi;
    TPM_RC retVal = TPM_RC_VALUE;
    const char *token, *comma;
    COMMAND_INDEX commandIndex;
    bool filtered = false;
    size_t toklen;

    /* NULL pointer for profile enables all */
    if (*newProfile == NULL) {
	RuntimeCommandsSetDefault(RuntimeCommands, maxStateFormatLevel);
	return TPM_RC_SUCCESS;
    }

    MemorySet(&RuntimeCommands->enabledCommandsByIdx, 0,
              sizeof(RuntimeCommands->enabledCommandsByIdx));

    token = *newProfile;
    while (1) {
	/* expecting: 20 or 0x32 or 20-30 or 0x30x-0x50 */
	comma = strchr(token, ',');
	if (comma)
	    toklen = (size_t)(comma - token);
	else
	    toklen = strlen(token);

	if (parseRange(token, &commandCodeLo, &commandCodeHi) < 0) {
	    TPMLIB_LogTPM2Error("Requested command range %.*s cannot be parsed.\n",
				(int)toklen, token);
	    goto exit;
	}
	if (CcToIdx(commandCodeLo) >= ARRAY_SIZE(s_CommandProperties) ||
	    CcToIdx(commandCodeHi) >= ARRAY_SIZE(s_CommandProperties)) {
	    TPMLIB_LogTPM2Error("Requested command range %.*s is invalid.\n",
				(int)toklen, token);
	    goto exit;
	}
	for (commandIndex = CcToIdx(commandCodeLo);
	     commandIndex <= CcToIdx(commandCodeHi);
	     commandIndex++) {
	    /* must not select unsupported commands */
	    if (!s_CommandProperties[commandIndex].name) {
		TPMLIB_LogTPM2Error("Requested command code 0x%x is not implemented.\n",
				    IdxToCc(commandIndex));
		goto exit;
	    }
	    if (s_CommandProperties[commandIndex].stateFormatLevel > maxStateFormatLevel) {
	        if (!filterByMaxSFL) {
		    TPMLIB_LogTPM2Error("Requested command code 0x%x requires stateFormatLevel '%u' but maximum allowed is '%u'.\n",
                                        IdxToCc(commandIndex),
                                        s_CommandProperties[commandIndex].stateFormatLevel,
                                        maxStateFormatLevel);
                    goto exit;
                }
                /* do not set enabled bit for this command */
                filtered = true;
                continue;
	    }
	    SET_BIT(commandIndex, RuntimeCommands->enabledCommandsByIdx);
	    assert(s_CommandProperties[commandIndex].stateFormatLevel > 0);
	    *stateFormatLevel = MAX(*stateFormatLevel,
	                            s_CommandProperties[commandIndex].stateFormatLevel);
	}

	if (!comma)
	    break;
	token = &comma[1];
    }

    /* reconcile chosen commands with those required */
    for (commandIndex = 0; commandIndex < ARRAY_SIZE(s_CommandProperties); commandIndex++) {
        if (!s_CommandProperties[commandIndex].name)
            continue;
        if (!s_CommandProperties[commandIndex].canBeDisabled &&
            !TEST_BIT(commandIndex, RuntimeCommands->enabledCommandsByIdx)) {
            TPMLIB_LogTPM2Error("Command %s (0x%x) must be enabled.\n",
                                s_CommandProperties[commandIndex].name, IdxToCc(commandIndex));
            goto exit;
        }
    }

    if (filtered) {
        /* if commands were filtered-out create a new string */
        char *tmp = RuntimeCommandsPrint(RuntimeCommands, RUNTIME_CMD_ENABLED, "");
        if (!tmp) {
            retVal = TPM_RC_MEMORY;
            goto exit;
        }
        free(*newProfile);
        *newProfile = tmp;
    }

    retVal = TPM_RC_SUCCESS;

exit:
    if (retVal != TPM_RC_SUCCESS)
	RuntimeCommandsSetDefault(RuntimeCommands, ~0);

    return retVal;
}

/* Switch to a new profile and return the old one. In case an error
 * occurs the old profile is again activated and an error code returned.
 */
LIB_EXPORT TPM_RC
RuntimeCommandsSwitchProfile(struct RuntimeCommands   *RuntimeCommands,
			     char                     *newProfile,
			     unsigned int              maxStateFormatLevel,
			     char                    **oldProfile)
{
    TPM_RC retVal;
    unsigned int stateFormatLevel = 0; // ignored

    *oldProfile = RuntimeCommands->commandsProfile;
    RuntimeCommands->commandsProfile = NULL;

    retVal = RuntimeCommandsSetProfile(RuntimeCommands, &newProfile,
				       &stateFormatLevel, maxStateFormatLevel,
				       false);
    if (retVal != TPM_RC_SUCCESS) {
	if (RuntimeCommandsSetProfile(RuntimeCommands, oldProfile,
				      &stateFormatLevel, ~0, false)) {
            /* roll-back failed */
	    TPMLIB_LogTPM2Error("RuntimeCommandsSwitchProfile: Unable to roll back to previously used commands profile: '%s'\n",
			        *oldProfile);
	}
	free(*oldProfile);
	*oldProfile = NULL;
    }
    return retVal;
}

/* Check whether the given command is runtime-enabled given it's index */
static BOOL
RuntimeCommandsCheckEnabledByIdx(struct RuntimeCommands *RuntimeCommands,
			         COMMAND_INDEX	         commandIndex      // IN: the index of the Command to Check
			         )
{
    if (commandIndex >= ARRAY_SIZE(s_CommandProperties)) {
        TPMLIB_LogPrintf("IsEnabled(0x%x): out-of-range command code\n",
                         IdxToCc(commandIndex));
        return FALSE;
    }
    TPMLIB_LogPrintf("IsEnabled(0x%x = '%s'): %d\n",
		     IdxToCc(commandIndex),
		     s_CommandProperties[commandIndex].name,
		     TEST_BIT(commandIndex, RuntimeCommands->enabledCommandsByIdx));
    if (!TEST_BIT(commandIndex, RuntimeCommands->enabledCommandsByIdx))
	return FALSE;
    return TRUE;
}

LIB_EXPORT BOOL
RuntimeCommandsCheckEnabled(struct RuntimeCommands *RuntimeCommands,
                            TPM_CC                  cc)
{
    if (cc > TPM_CC_LAST || cc < TPM_CC_FIRST)
        return FALSE;
    return RuntimeCommandsCheckEnabledByIdx(RuntimeCommands, CcToIdx(cc));
}

/* Get the number of enabled commands. */
LIB_EXPORT UINT32
RuntimeCommandsCountEnabled(struct RuntimeCommands *RuntimeCommands)
{
    unsigned int val = 0;
    size_t commandIndex;
    UINT32 count = 0;

    MUST_BE(sizeof(val) == 4);

    for (commandIndex = 0;
         commandIndex < sizeof(RuntimeCommands->enabledCommandsByIdx);
         commandIndex++) {
        val <<= 8;
        val |= RuntimeCommands->enabledCommandsByIdx[commandIndex];
        if ((commandIndex & 0x3) == 0x3) {
            count += __builtin_popcount(val);
            val = 0;
        }
    }
    if (val)
        count += __builtin_popcount(val);
    return count;
}

/* Append a command code or command code range to an optional given buffer.
 * Return a new buffer and free the given buffer.
 */
static char *
RuntimeCommandPrint(char   *buffer,
		    BOOL    first,
		    TPM_CC  commandCodeLo,
		    TPM_CC  commandCodeHi)
{
    char bufferlo[12], bufferhi[12];
    char *nbuffer = NULL;
    int n;

    snprintf(bufferlo, sizeof(bufferlo), "0x%x", commandCodeLo);
    if (commandCodeLo == commandCodeHi) {
	n = asprintf(&nbuffer, "%s%s%s",
		     buffer ? buffer : "",
		     first ? "" : CMD_SEPARATOR_STR,
		     bufferlo);
    } else {
	snprintf(bufferhi, sizeof(bufferhi), "0x%x", commandCodeHi);
	n = asprintf(&nbuffer, "%s%s%s-%s",
		     buffer ? buffer : "",
		     first ? "" : CMD_SEPARATOR_STR,
		     bufferlo, bufferhi);
    }
    free(buffer);
    if (n < 0)
	return NULL;

    return nbuffer;
}

/*
 * Determine the size of a byte array where each bit represents a command.
 * The size of the array depends on the command with the highest command code
 * that is enabled. This function can be used to determine how many bytes
 * of the ppList and auditCommands bitmaps are used at maximum and need to be
 * written.
 */
LIB_EXPORT size_t
RuntimeCommandsGetArraySize(struct RuntimeCommands *RuntimeCommands)
{
    size_t i;

    /* search for byte where command with highest code is enabled */
    for (i = sizeof(RuntimeCommands->enabledCommandsByIdx) - 1;
         (ssize_t)i >= 0;
         i--) {
        if (RuntimeCommands->enabledCommandsByIdx[i])
            return i + 1;
    }
    return 0;
}

LIB_EXPORT char *
RuntimeCommandsPrint(struct RuntimeCommands    *RuntimeCommands,
		     enum RuntimeCommandType    rct,
		     const char                *quote)
{
    TPM_CC commandCodeLo = 0, commandCodeHi = 0;
    char *buffer, *nbuffer = NULL;
    BOOL first = true, doPrint;
    size_t commandIndex;
    int n;

    buffer = strdup(quote);
    if (!buffer)
	return NULL;

    for (commandIndex = 0; commandIndex < ARRAY_SIZE(s_CommandProperties); commandIndex++) {
	// skip over unsupported algorithms
	if (!s_CommandProperties[commandIndex].name)
	    continue;

	switch (rct) {
	case RUNTIME_CMD_IMPLEMENTED:
	    // no filter
	    doPrint = true;
	    break;
	case RUNTIME_CMD_CAN_BE_DISABLED:
	    doPrint = s_CommandProperties[commandIndex].canBeDisabled;
	    break;
	case RUNTIME_CMD_ENABLED:
	    // skip over disabled ones
	    doPrint = RuntimeCommandsCheckEnabledByIdx(RuntimeCommands, commandIndex);
	    break;
	case RUNTIME_CMD_DISABLED:
	    // skip over enabled ones
	    doPrint = !RuntimeCommandsCheckEnabledByIdx(RuntimeCommands, commandIndex);
	    break;
	default:
	    continue;
	}

	if (doPrint) {
	    if (commandCodeLo == 0) {
		commandCodeLo = commandCodeHi = IdxToCc(commandIndex);
		continue;
	    }
	    if (commandCodeHi + 1 == (TPM_CC)IdxToCc(commandIndex)) {
		commandCodeHi++;
		continue;
	    }
	}

	if (!doPrint && commandCodeLo == 0)
	    continue;

	buffer = RuntimeCommandPrint(buffer, first, commandCodeLo, commandCodeHi);
	if (!buffer)
	    return NULL;

	first = false;

	if (doPrint) {
	    commandCodeLo = commandCodeHi = IdxToCc(commandIndex);
	} else {
	    commandCodeLo = 0;
	}
    }

    if (commandCodeLo != 0) {
	buffer = RuntimeCommandPrint(buffer, first, commandCodeLo, commandCodeHi);
	if (!buffer)
	    return NULL;
    }

    n = asprintf(&nbuffer, "%s%s", buffer, quote);
    free(buffer);
    if (n < 0)
	return NULL;

    return nbuffer;
}
