// SPDX-License-Identifier: BSD-2-Clause

//** Introduction
//
// This header file is used to 'splice' the OpenSSL hash code into the TPM code.
//
#ifndef _CRYPTOLIBS_OSSL_HASHTYPES_H_
#define _CRYPTOLIBS_OSSL_HASHTYPES_H_

#define HASH_LIB_OSSL

#include <openssl/sha.h>

#if ALG_SM3_256
#  if defined(OPENSSL_NO_SM3) || OPENSSL_VERSION_NUMBER < 0x10101010L
#    error "Current version of OpenSSL doesn't support SM3"
#  elif OPENSSL_VERSION_NUMBER >= 0x10200000L
#    include <openssl/sm3.h>
#  else
// OpenSSL 1.1.1 keeps smX.h headers in the include/crypto directory,
// and they do not get installed as part of the libssl package
#    define SM3_LBLOCK (64 / 4)

typedef struct SM3state_st
{
    unsigned int A, B, C, D, E, F, G, H;
    unsigned int Nl, Nh;
    unsigned int data[SM3_LBLOCK];
    unsigned int num;
} SM3_CTX;

int sm3_init(SM3_CTX* c);
int sm3_update(SM3_CTX* c, const void* data, size_t len);
int sm3_final(unsigned char* md, SM3_CTX* c);
#  endif  // OpenSSL < 1.2
#endif    // ALG_SM3_256

#include <openssl/ossl_typ.h>

//***************************************************************
//** Links to the OpenSSL HASH code
//***************************************************************

// Redefine the internal name used for each of the hash state structures to the
// name used by the library.
// These defines need to be known in all parts of the TPM so that the structure
// sizes can be properly computed when needed.
#define tpmHashStateSHA1_t    SHA_CTX
#define tpmHashStateSHA256_t  SHA256_CTX
#define tpmHashStateSHA384_t  SHA512_CTX
#define tpmHashStateSHA512_t  SHA512_CTX
#define tpmHashStateSM3_256_t SM3_CTX

// The defines below are only needed when compiling CryptHash.c or CryptSmac.c.
// This isolation is primarily to avoid name space collision. However, if there
// is a real collision, it will likely show up when the linker tries to put things
// together.

#ifdef _CRYPT_HASH_C_

typedef BYTE*       PBYTE;
typedef const BYTE* PCBYTE;

// Define the interface between CryptHash.c to the functions provided by the
// library. For each method, define the calling parameters of the method and then
// define how the method is invoked in CryptHash.c.
//
// All hashes are required to have the same calling sequence. If they don't, create
// a simple adaptation function that converts from the "standard" form of the call
// to the form used by the specific hash (and then send a nasty letter to the
// person who wrote the hash function for the library).
//
// The macro that calls the method also defines how the
// parameters get swizzled between the default form (in CryptHash.c)and the
// library form.
//
// Initialize the hash context
#define HASH_START_METHOD_DEF void(HASH_START_METHOD)(PANY_HASH_STATE state)
#define HASH_START(hashState) ((hashState)->def->method.start)(&(hashState)->state);

// Add data to the hash
#define HASH_DATA_METHOD_DEF \
    void(HASH_DATA_METHOD)(PANY_HASH_STATE state, PCBYTE buffer, size_t size)
#define HASH_DATA(hashState, dInSize, dIn) \
    ((hashState)->def->method.data)(&(hashState)->state, dIn, dInSize)

// Finalize the hash and get the digest
#define HASH_END_METHOD_DEF \
    void(HASH_END_METHOD)(BYTE * buffer, PANY_HASH_STATE state)
#define HASH_END(hashState, buffer) \
    ((hashState)->def->method.end)(buffer, &(hashState)->state)

// Copy the hash context
// Note: For import, export, and copy, memcpy() is used since there is no
// reformatting necessary between the internal and external forms.
#define HASH_STATE_COPY_METHOD_DEF \
    void(HASH_STATE_COPY_METHOD)(  \
        PANY_HASH_STATE to, PCANY_HASH_STATE from, size_t size)
#define HASH_STATE_COPY(hashStateOut, hashStateIn)            \
    ((hashStateIn)->def->method.copy)(&(hashStateOut)->state, \
                                      &(hashStateIn)->state,  \
                                      (hashStateIn)->def->contextSize)

// Copy (with reformatting when necessary) an internal hash structure to an
// external blob
#define HASH_STATE_EXPORT_METHOD_DEF \
    void(HASH_STATE_EXPORT_METHOD)(BYTE * to, PCANY_HASH_STATE from, size_t size)
#define HASH_STATE_EXPORT(to, hashStateFrom)           \
    ((hashStateFrom)->def->method.copyOut)(            \
        &(((BYTE*)(to))[offsetof(HASH_STATE, state)]), \
        &(hashStateFrom)->state,                       \
        (hashStateFrom)->def->contextSize)

// Copy from an external blob to an internal formate (with reformatting when
// necessary
#define HASH_STATE_IMPORT_METHOD_DEF \
    void(HASH_STATE_IMPORT_METHOD)(PANY_HASH_STATE to, const BYTE* from, size_t size)
#define HASH_STATE_IMPORT(hashStateTo, from)                   \
    ((hashStateTo)->def->method.copyIn)(                       \
        &(hashStateTo)->state,                                 \
        &(((const BYTE*)(from))[offsetof(HASH_STATE, state)]), \
        (hashStateTo)->def->contextSize)

// Function aliases. The code in CryptHash.c uses the internal designation for the
// functions. These need to be translated to the function names of the library.
#define tpmHashStart_SHA1          SHA1_Init
#define tpmHashData_SHA1           SHA1_Update
#define tpmHashEnd_SHA1            SHA1_Final
#define tpmHashStateCopy_SHA1      memcpy
#define tpmHashStateExport_SHA1    memcpy
#define tpmHashStateImport_SHA1    memcpy
#define tpmHashStart_SHA256        SHA256_Init
#define tpmHashData_SHA256         SHA256_Update
#define tpmHashEnd_SHA256          SHA256_Final
#define tpmHashStateCopy_SHA256    memcpy
#define tpmHashStateExport_SHA256  memcpy
#define tpmHashStateImport_SHA256  memcpy
#define tpmHashStart_SHA384        SHA384_Init
#define tpmHashData_SHA384         SHA384_Update
#define tpmHashEnd_SHA384          SHA384_Final
#define tpmHashStateCopy_SHA384    memcpy
#define tpmHashStateExport_SHA384  memcpy
#define tpmHashStateImport_SHA384  memcpy
#define tpmHashStart_SHA512        SHA512_Init
#define tpmHashData_SHA512         SHA512_Update
#define tpmHashEnd_SHA512          SHA512_Final
#define tpmHashStateCopy_SHA512    memcpy
#define tpmHashStateExport_SHA512  memcpy
#define tpmHashStateImport_SHA512  memcpy
#define tpmHashStart_SM3_256       sm3_init
#define tpmHashData_SM3_256        sm3_update
#define tpmHashEnd_SM3_256         sm3_final
#define tpmHashStateCopy_SM3_256   memcpy
#define tpmHashStateExport_SM3_256 memcpy
#define tpmHashStateImport_SM3_256 memcpy

#endif  // _CRYPT_HASH_C_

union SMAC_STATES;

// These definitions add the high-level methods for processing state that may be
// an SMAC
typedef void (*SMAC_DATA_METHOD)(
    union SMAC_STATES* state, UINT32 size, const BYTE* buffer);

typedef UINT16 (*SMAC_END_METHOD)(
    union SMAC_STATES* state, UINT32 size, BYTE* buffer);

typedef struct sequenceMethods
{
    SMAC_DATA_METHOD data;
    SMAC_END_METHOD  end;
} SMAC_METHODS;

#define SMAC_IMPLEMENTED (CC_MAC || CC_MAC_Start)

// These definitions are here because the SMAC state is in the union of hash states.
typedef struct tpmCmacState
{
    TPM_ALG_ID    symAlg;
    UINT16        keySizeBits;
    INT16         bcount;  // current count of bytes accumulated in IV
    TPM2B_IV      iv;      // IV buffer
    TPM2B_SYM_KEY symKey;
} tpmCmacState_t;

typedef union SMAC_STATES
{
#if ALG_CMAC
    tpmCmacState_t cmac;
#endif
    UINT64 pad;
} SMAC_STATES;

typedef struct SMAC_STATE
{
    SMAC_METHODS smacMethods;
    SMAC_STATES  state;
} SMAC_STATE;

#if ALG_SHA1
#  define IF_IMPLEMENTED_SHA1(op) op(SHA1, Sha1)
#else
#  define IF_IMPLEMENTED_SHA1(op)
#endif
#if ALG_SHA256
#  define IF_IMPLEMENTED_SHA256(op) op(SHA256, Sha256)
#else
#  define IF_IMPLEMENTED_SHA256(op)
#endif
#if ALG_SHA384
#  define IF_IMPLEMENTED_SHA384(op) op(SHA384, Sha384)
#else
#  define IF_IMPLEMENTED_SHA384(op)
#endif
#if ALG_SHA512
#  define IF_IMPLEMENTED_SHA512(op) op(SHA512, Sha512)
#else
#  define IF_IMPLEMENTED_SHA512(op)
#endif
#if ALG_SM3_256
#  define IF_IMPLEMENTED_SM3_256(op) op(SM3_256, Sm3_256)
#else
#  define IF_IMPLEMENTED_SM3_256(op)
#endif
#if ALG_SHA3_256
#  define IF_IMPLEMENTED_SHA3_256(op) op(SHA3_256, Sha3_256)
#else
#  define IF_IMPLEMENTED_SHA3_256(op)
#endif
#if ALG_SHA3_384
#  define IF_IMPLEMENTED_SHA3_384(op) op(SHA3_384, Sha3_384)
#else
#  define IF_IMPLEMENTED_SHA3_384(op)
#endif
#if ALG_SHA3_512
#  define IF_IMPLEMENTED_SHA3_512(op) op(SHA3_512, Sha3_512)
#else
#  define IF_IMPLEMENTED_SHA3_512(op)
#endif

#define FOR_EACH_HASH(op)       \
    IF_IMPLEMENTED_SHA1(op)     \
    IF_IMPLEMENTED_SHA256(op)   \
    IF_IMPLEMENTED_SHA384(op)   \
    IF_IMPLEMENTED_SHA512(op)   \
    IF_IMPLEMENTED_SM3_256(op)  \
    IF_IMPLEMENTED_SHA3_256(op) \
    IF_IMPLEMENTED_SHA3_384(op) \
    IF_IMPLEMENTED_SHA3_512(op)

#define HASH_TYPE(HASH, Hash) tpmHashState##HASH##_t Hash;
typedef union
{
    FOR_EACH_HASH(HASH_TYPE)
// Additions for symmetric block cipher MAC
#if SMAC_IMPLEMENTED
    SMAC_STATE smac;
#endif
    // to force structure alignment to be no worse than HASH_ALIGNMENT
#if HASH_ALIGNMENT == 8
    uint64_t align;
#else
#if defined(__x86_64__)		// libtpms added begin
# error Wrong HASH_ALIGNMENT
#endif				// libtpms added end
    uint32_t align;
#endif
} ANY_HASH_STATE;

typedef ANY_HASH_STATE*       PANY_HASH_STATE;
typedef const ANY_HASH_STATE* PCANY_HASH_STATE;

#define ALIGNED_SIZE(x, b) ((((x) + (b) - 1) / (b)) * (b))
// MAX_HASH_STATE_SIZE will change with each implementation. It is assumed that
// a hash state will not be larger than twice the block size plus some
// overhead (in this case, 16 bytes). The overall size needs to be as
// large as any of the hash contexts. The structure needs to start on an
// alignment boundary and be an even multiple of the alignment
#define MAX_HASH_STATE_SIZE         ((2 * MAX_HASH_BLOCK_SIZE) + 16)
#define MAX_HASH_STATE_SIZE_ALIGNED ALIGNED_SIZE(MAX_HASH_STATE_SIZE, HASH_ALIGNMENT)

// This is an aligned byte array that will hold any of the hash contexts.
typedef ANY_HASH_STATE ALIGNED_HASH_STATE;

// The header associated with the hash library is expected to define the methods
// which include the calling sequence. When not compiling CryptHash.c, the methods
// are not defined so we need placeholder functions for the structures

#ifndef HASH_START_METHOD_DEF
#  define HASH_START_METHOD_DEF void(HASH_START_METHOD)(void)
#endif
#ifndef HASH_DATA_METHOD_DEF
#  define HASH_DATA_METHOD_DEF void(HASH_DATA_METHOD)(void)
#endif
#ifndef HASH_END_METHOD_DEF
#  define HASH_END_METHOD_DEF void(HASH_END_METHOD)(void)
#endif
#ifndef HASH_STATE_COPY_METHOD_DEF
#  define HASH_STATE_COPY_METHOD_DEF void(HASH_STATE_COPY_METHOD)(void)
#endif
#ifndef HASH_STATE_EXPORT_METHOD_DEF
#  define HASH_STATE_EXPORT_METHOD_DEF void(HASH_STATE_EXPORT_METHOD)(void)
#endif
#ifndef HASH_STATE_IMPORT_METHOD_DEF
#  define HASH_STATE_IMPORT_METHOD_DEF void(HASH_STATE_IMPORT_METHOD)(void)
#endif

// Define the prototypical function call for each of the methods. This defines the
// order in which the parameters are passed to the underlying function.
typedef HASH_START_METHOD_DEF;
typedef HASH_DATA_METHOD_DEF;
typedef HASH_END_METHOD_DEF;
typedef HASH_STATE_COPY_METHOD_DEF;
typedef HASH_STATE_EXPORT_METHOD_DEF;
typedef HASH_STATE_IMPORT_METHOD_DEF;

typedef struct _HASH_METHODS
{
    HASH_START_METHOD*        start;
    HASH_DATA_METHOD*         data;
    HASH_END_METHOD*          end;
    HASH_STATE_COPY_METHOD*   copy;     // Copy a hash block
    HASH_STATE_EXPORT_METHOD* copyOut;  // Copy a hash block from a hash
                                        // context
    HASH_STATE_IMPORT_METHOD* copyIn;   // Copy a hash block to a proper hash
                                        // context
} HASH_METHODS, *PHASH_METHODS;

#define HASH_TPM2B(HASH, Hash) TPM2B_TYPE(HASH##_DIGEST, HASH##_DIGEST_SIZE);

FOR_EACH_HASH(HASH_TPM2B)

// When the TPM implements RSA, the hash-dependent OID pointers are part of the
// HASH_DEF. These macros conditionally add the OID reference to the HASH_DEF and the
// HASH_DEF_TEMPLATE.
#if ALG_RSA
#  define PKCS1_HASH_REF  const BYTE* PKCS1;
#  define PKCS1_OID(NAME) , OID_PKCS1_##NAME
#else
#  define PKCS1_HASH_REF
#  define PKCS1_OID(NAME)
#endif

// When the TPM implements ECC, the hash-dependent OID pointers are part of the
// HASH_DEF. These macros conditionally add the OID reference to the HASH_DEF and the
// HASH_DEF_TEMPLATE.
#if ALG_ECDSA
#  define ECDSA_HASH_REF  const BYTE* ECDSA;
#  define ECDSA_OID(NAME) , OID_ECDSA_##NAME
#else
#  define ECDSA_HASH_REF
#  define ECDSA_OID(NAME)
#endif

typedef const struct HASH_DEF_STRUCT
{
    HASH_METHODS method;
    uint16_t     blockSize;
    uint16_t     digestSize;
    uint16_t     contextSize;
    uint16_t     hashAlg;
    const BYTE*  OID;
    PKCS1_HASH_REF      // PKCS1 OID
        ECDSA_HASH_REF  // ECDSA OID
} HASH_DEF, *PHASH_DEF;

// Macro to fill in the HASH_DEF for an algorithm. For SHA1, the instance would be:
//  HASH_DEF_TEMPLATE(Sha1, SHA1)
// This handles the difference in capitalization for the various pieces.
#define HASH_DEF_TEMPLATE(HASH, Hash)                               \
    HASH_DEF Hash##_Def =                                           \
        {{                                                          \
             (HASH_START_METHOD*)&tpmHashStart_##HASH,              \
             (HASH_DATA_METHOD*)&tpmHashData_##HASH,                \
             (HASH_END_METHOD*)&tpmHashEnd_##HASH,                  \
             (HASH_STATE_COPY_METHOD*)&tpmHashStateCopy_##HASH,     \
             (HASH_STATE_EXPORT_METHOD*)&tpmHashStateExport_##HASH, \
             (HASH_STATE_IMPORT_METHOD*)&tpmHashStateImport_##HASH, \
         },                                                         \
         HASH##_BLOCK_SIZE,  /*block size */                        \
         HASH##_DIGEST_SIZE, /*data size */                         \
         sizeof(tpmHashState##HASH##_t),                            \
         TPM_ALG_##HASH,                                            \
         OID_##HASH PKCS1_OID(HASH) ECDSA_OID(HASH)};

// These definitions are for the types that can be in a hash state structure.
// These types are used in the cryptographic utilities. This is a define rather than
// an enum so that the size of this field can be explicit.
typedef BYTE HASH_STATE_TYPE;
#define HASH_STATE_EMPTY ((HASH_STATE_TYPE)0)
#define HASH_STATE_HASH  ((HASH_STATE_TYPE)1)
#define HASH_STATE_HMAC  ((HASH_STATE_TYPE)2)
#if CC_MAC || CC_MAC_Start
#  define HASH_STATE_SMAC ((HASH_STATE_TYPE)3)
#endif

// This is the structure that is used for passing a context into the hashing
// functions. It should be the same size as the function context used within
// the hashing functions. This is checked when the hash function is initialized.
// This version uses a new layout for the contexts and a different definition. The
// state buffer is an array of HASH_UNIT values so that a decent compiler will put
// the structure on a HASH_UNIT boundary. If the structure is not properly aligned,
// the code that manipulates the structure will copy to a properly aligned
// structure before it is used and copy the result back. This just makes things
// slower.
// NOTE: This version of the state had the pointer to the update method in the
// state. This is to allow the SMAC functions to use the same structure without
// having to replicate the entire HASH_DEF structure.
typedef struct _HASH_STATE
{
    HASH_STATE_TYPE type;  // type of the context
    TPM_ALG_ID      hashAlg;
    PHASH_DEF       def;
    ANY_HASH_STATE  state;
} HASH_STATE, *PHASH_STATE;
typedef const HASH_STATE* PCHASH_STATE;

//** HMAC State Structures

// An HMAC_STATE structure contains an opaque HMAC stack state. A caller would
// use this structure when performing incremental HMAC operations. This structure
// contains a hash state and an HMAC key and allows slightly better stack
// optimization than adding an HMAC key to each hash state.
typedef struct hmacState
{
    HASH_STATE       hashState;  // the hash state
    TPM2B_HASH_BLOCK hmacKey;    // the HMAC key
} HMAC_STATE, *PHMAC_STATE;

// This is for the external hash state. This implementation assumes that the size
// of the exported hash state is no larger than the internal hash state.
typedef struct
{
    BYTE buffer[sizeof(HASH_STATE)];
} EXPORT_HASH_STATE, *PEXPORT_HASH_STATE;

typedef const EXPORT_HASH_STATE* PCEXPORT_HASH_STATE;

#endif  // _CRYPTOLIBS_OSSL_HASHTYPES_H_
