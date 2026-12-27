// SPDX-License-Identifier: BSD-2-Clause

// This file contains the build switches. This contains switches for multiple
// versions of the crypto-library so some may not apply to your environment.
//

#ifndef _COMPILER_DEPENDENCIES_H_
#define _COMPILER_DEPENDENCIES_H_

#if defined(__GNUC__)
#  include "CompilerDependencies_gcc.h"
#elif defined(_MSC_VER)
#  include "CompilerDependencies_msvc.h"
#else
#  error unexpected
#endif

#include <stdint.h>
#include <stddef.h>

// Things that are not defined should be defined as <empty>

#ifndef NORETURN
#  define NORETURN
#endif
#ifndef FALLTHROUGH
#  define FALLTHROUGH
#endif
#ifndef LIB_EXPORT
#  define LIB_EXPORT
#endif
#ifndef LIB_IMPORT
#  define LIB_IMPORT
#endif
#ifndef _REDUCE_WARNING_LEVEL_
#  define _REDUCE_WARNING_LEVEL_(n)
#endif
#ifndef _NORMAL_WARNING_LEVEL_
#  define _NORMAL_WARNING_LEVEL_
#endif
#ifndef NOT_REFERENCED
#  define NOT_REFERENCED(x) ((void)(x))
#endif

#ifdef _POSIX_
typedef int SOCKET;
#endif

#ifdef __cplusplus
#  define TPM_STATIC_ASSERT(e) static_assert(e, "static assert")
#else
#  define TPM_STATIC_ASSERT(e) _Static_assert(e, "static assert")
#endif

#if COMPILER_CHECKS
// pre static_assert static_assert
#  define MUST_BE(e) TPM_STATIC_ASSERT(e)
#else
// intentionally disabled, fine.
#  define MUST_BE(e)
#endif

#endif  // _COMPILER_DEPENDENCIES_H_
