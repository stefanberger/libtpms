// SPDX-License-Identifier: BSD-2-Clause

// system headers for the simulator, both Windows and Linux

#ifndef _SIMULATOR_SYSHEADERS_H_
#define _SIMULATOR_SYSHEADERS_H_
// include the system headers silencing warnings that occur with /Wall
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>

#ifdef _MSC_VER
#  include <windows.h>
#  include <winsock.h>
typedef int socklen_t;
#elif defined(__unix__) || defined(__APPLE__)
#  include <unistd.h>
#  include <errno.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <sys/socket.h>
#  include <pthread.h>
// simulate certain windows APIs
#  define ZeroMemory(ptr, sz) (memset((ptr), 0, (sz)))
#  define closesocket(x)      close(x)
#  define INVALID_SOCKET      (-1)
#  define SOCKET_ERROR        (-1)
#  define WSAGetLastError()   (errno)
#  define WSAEADDRINUSE       EADDRINUSE
#  define INT_PTR             intptr_t
typedef int SOCKET;
#  define _strcmpi            strcasecmp
#else
#  error "Unsupported platform."
#endif  // _MSC_VER
#endif  // _SIMULATOR_SYSHEADERS_H_
