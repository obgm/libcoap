# CMakeLists.txt for libcoap
#
# Copyright (C) 2020 Carlos Gomes Martinho <carlos.gomes_martinho@siemens.com>
# Copyright (C) 2020-2026 Jon Shallow <supjps-libcoap@jpshallow.com>
#
# SPDX-License-Identifier: BSD-2-Clause
#
# This file is part of the CoAP library libcoap. Please see README for terms
# of use.

cmake_minimum_required(VERSION 3.10)

project(
  libcoap
  VERSION 4.3.5
  LANGUAGES C)

set(LIBCOAP_API_VERSION 3)
set(LIBCOAP_ABI_VERSION 3.2.2)

set(COAP_LIBRARY_NAME "coap-${LIBCOAP_API_VERSION}")
set(LIBCOAP_NAME_SUFFIX "${LIBCOAP_API_VERSION}")

if(NOT ZEPHYR_BASE)
option(
  BUILD_SHARED_LIBS
  "Build shared libs"
  OFF)
else() # ! ZEPHYR_BASE
  # provided by the zephyr build system
endif() # ! ZEPHYR_BASE

#
# global compiler options
# (need to do it before add_library())
#

if(NOT ZEPHYR_BASE)
add_compile_options(
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wall>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wcast-qual>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wextra>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wformat-security>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Winline>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wmissing-declarations>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wmissing-prototypes>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wnested-externs>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wpointer-arith>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wshadow>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wstrict-prototypes>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wswitch-default>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wswitch-enum>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wunused>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wwrite-strings>)
else() # ! ZEPHYR_BASE
  # provided by the zephyr build system
endif() # ! ZEPHYR_BASE

if(MINGW)
add_compile_options(
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>>:-Wno-format>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>>:-Wno-format-security>
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>>:-Wno-c23-extensions>)
endif()

if(${WARNING_TO_ERROR})
add_compile_options(
  $<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Werror>)
endif()

if(MSVC)
  option(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS "Export all symbols when compiling to a .dll" ON)
  # add_compile_options(/Wall /wd4100 /wd4820 /wd4668 /wd4061)
  if(${WARNING_TO_ERROR})
    add_compile_options(/WX)
  endif()
endif()

if(ENABLE_SANITIZER)
  if(MSVC)
    add_compile_options(/fsanitize=address,undefined)
    add_link_options(/fsanitize=address,undefined)
    set(SAN_CFLAGS "/fsanitize=address,undefined")
    set(SAN_LIBS "/fsanitize=address,undefined")
  else()
    add_compile_options(-fsanitize=address,undefined -g -fno-omit-frame-pointer -fsanitize-address-use-after-scope)
    add_link_options(-fsanitize=address,undefined)
    set(SAN_CFLAGS "-fsanitize=address,undefined -g -fno-omit-frame-pointer -fsanitize-address-use-after-scope")
    set(SAN_LIBS "-fsanitize=address,undefined")
  endif()
  message(STATUS "AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) enabled")
endif()

if(ENABLE_SANITIZER_TSAN)
  if(ENABLE_SANITIZER)
    message(
      FATAL_ERROR
        "ENABLE_SANITIZER and ENABLE_SANITIZER_TSAN mutually exclusive and cannot be set together")
  endif()
  if(MSVC)
    add_compile_options(/fsanitize=thread)
    add_link_options(/fsanitize=thread)
    set(SAN_CFLAGS "/fsanitize=thread")
    set(SAN_LIBS "/fsanitize=thread")
  else()
    add_compile_options(-fsanitize=thread -g)
    add_link_options(-fsanitize=thread)
    set(SAN_CFLAGS "-fsanitize=thread -g")
    set(SAN_LIBS "-fsanitize=thread")
  endif()
  message(STATUS "ThreadsSanitizer (TSan) enabled")
endif()

#
# The libcoap library
#

add_library(${COAP_LIBRARY_NAME})
if(NOT ZEPHYR_BASE)
#  set_property(TARGET ${COAP_LIBRARY_NAME} PROPERTY C_STANDARD 99)
endif() # ! ZEPHYR_BASE
if(${CMAKE_VERSION} VERSION_GREATER "3.20.0")
  if(${CMAKE_VERSION} VERSION_LESS "3.28.0")
    cmake_policy(SET CMP0115 OLD) # Suppresses libcoap configuration warning
  endif()
endif()

set_target_properties(${COAP_LIBRARY_NAME} PROPERTIES SOVERSION ${LIBCOAP_API_VERSION})
set_target_properties(${COAP_LIBRARY_NAME} PROPERTIES VERSION ${LIBCOAP_ABI_VERSION})

#
# options to tweak the library
#

if(NOT ZEPHYR_BASE)
option(
  ENABLE_DTLS
  "enable building with DTLS support"
  ON)
set(DTLS_BACKEND
    "default"
    CACHE
      STRING
      "\
Name of the dtls backend, only relevant if `ENABLE_DTLS` is ON which is default. \
Possible values: default, gnutls, openssl, wolfssl, mbedtls, tinydtls and openhitls. \
If specified then this library will be searched and if found also used. \
If not found then the cmake configuration will stop with an error. \
If not specified, then cmake will try to use the first one found in the following order: \
gnutls, openssl, wolfssl, mbedtls, tinydtls, openhitls \
    ")
set_property(
  CACHE DTLS_BACKEND
  PROPERTY STRINGS
           default
           none
           gnutls
           openssl
           wolfssl
           mbedtls
           tinydtls
           openhitls)
set(OSCORE_BACKEND
    "none"
    CACHE
      STRING
      "\
Name of the oscore backend, only relevant if `ENABLE_DTLS` is OFF which is not the \
default. Possible values: none, mbedtls and openhitls. \
If specified then this library will be searched and if found also used. \
If not found then the cmake configuration will stop with an error. \
    ")
set_property(
  CACHE OSCORE_BACKEND
  PROPERTY STRINGS
           none
           mbedtls
           openhitls)
option(
  USE_VENDORED_TINYDTLS
  "compile with the tinydtls project in the submodule if on, otherwise try to find the compiled lib with find_package"
  ON)
option(
  ENABLE_CLIENT_MODE
  "compile with support for client mode code"
  ON)
option(
  ENABLE_SERVER_MODE
  "compile with support for server mode code"
  ON)
option(
  ENABLE_PROXY_CODE
  "compile with support for proxy code"
  ON)
option(
  ENABLE_OSCORE
  "compile with support for OSCORE"
  ON)
option(
  ENABLE_OSCORE_GROUP
  "compile with support for OSCORE Group"
  OFF)
option(
  WITH_OBSERVE_PERSIST
  "compile with observe persist support for server restarts"
  ON)
option(
  WITH_EPOLL
  "compile with epoll support"
  ON)
option(
  ENABLE_THREAD_SAFE
  "enable building with thread safe support"
  ON)
option(
  ENABLE_THREAD_RECURSIVE_LOCK_CHECK
  "enable building with thread recursive lock detection"
  OFF)
option(
  ENABLE_THREAD_NUM_LOGGING
  "enable building with thread number logging support"
  ON)
option(
  ENABLE_SMALL_STACK
  "enable if the system has small stack size"
  OFF)
option(
  ENABLE_TCP
  "enable building with TCP support"
  ON)
option(
  ENABLE_IPV4
  "enable building with IPv4 support"
  ON)
option(
  ENABLE_IPV6
  "enable building with IPv6 support"
  ON)
if(LINUX)
option(
  ENABLE_AF_LLC
  "enable building with LLC socket support"
  ON)
endif()
option(
  ENABLE_AF_UNIX
  "enable building with Unix socket support"
  ON)
option(
  ENABLE_AF_NO_SOCKET
  "enable building with support for AF_NO_SOCKET (application carried) sessions"
  ON)
option(
  ENABLE_WS
  "enable building with WebSockets support"
  ON)
option(
  ENABLE_ASYNC
  "enable building with async separate response support"
  ON)
option(
  ENABLE_Q_BLOCK
  "enable building with Q-Block (RFC9177) support"
  ON)
option(
  ENABLE_TESTS
  "build also tests"
  OFF)
option(
  ENABLE_EXAMPLES
  "build also examples"
  ON)
option(
  ENABLE_DOCS
  "build also doxygen documentation"
  ON)
option(
  WARNING_TO_ERROR
  "force all compiler warnings to be errors"
  OFF)
option(
  ENABLE_SANITIZER
  "enable AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan)"
  OFF)
option(
  ENABLE_SANITIZER_TSAN
  "enable ThreadSanitizer (TSan)"
  OFF)
set(MAX_LOGGING_LEVEL
    "8"
    CACHE
      STRING
      "\
Only build logging code up to and including the specified logging level (0 - 8)[default=8]]
    ")
set_property(
  CACHE MAX_LOGGING_LEVEL
  PROPERTY STRINGS
           "0"
           "1"
           "2"
           "3"
           "4"
           "5"
           "6"
           "7"
           "8")

else() # ! ZEPHYR_BASE
  # provided by zephyr/CMakeLists.txt and zephyr/Kconfig
endif() # ! ZEPHYR_BASE

if(NOT CMAKE_C_STANDARD)
  set(CMAKE_C_STANDARD 11)
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

if(MSVC)
  add_definitions(-D_CRT_SECURE_NO_WARNINGS)
endif()

if(APPLE)
  add_definitions(-D__APPLE_USE_RFC_3542=1)
endif()

list(APPEND CMAKE_MODULE_PATH ${CMAKE_BINARY_DIR})
list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_BINARY_DIR})
list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)

include(CheckCSourceCompiles)
include(CheckFunctionExists)
include(CheckIncludeFile)
include(CheckSymbolExists)
include(CheckTypeSize)
include(TestBigEndian)

if(NOT ZEPHYR_BASE)
# check for headers
  check_include_file(arpa/inet.h HAVE_ARPA_INET_H)
  check_include_file(assert.h HAVE_ASSERT_H)
  check_include_file(byteswap.h HAVE_BYTESWAP_H)
  check_include_file(errno.h HAVE_ERRNO_H)
  check_include_file(float.h HAVE_FLOAT_H)
  check_include_file(ifaddrs.h HAVE_IFADDRS_H)
  check_include_file(inttypes.h HAVE_INTTYPES_H)
  check_include_file(limits.h HAVE_LIMITS_H)
  check_include_file(linux/errqueue.h HAVE_LINUX_ERRQUEUE_H -D_LINUX_ERRQUEUE_H)
  check_include_file(linux/llc.h HAVE_LINUX_LLC_H)
  check_include_file(memory.h HAVE_MEMORY_H)
  check_include_file(netdb.h HAVE_NETDB_H)
  check_include_file(netinet/ether.h HAVE_NETINET_ETHER_H)
  check_include_file(netinet/icmp6.h HAVE_NETINET_ICMP6_H)
  check_include_file(netinet/in.h HAVE_NETINET_IN_H)
  check_include_file(netinet/ip_icmp.h HAVE_NETINET_IP_ICMP_H)
  check_include_file(net/if.h HAVE_NET_IF_H)
  check_include_file(pthread.h HAVE_PTHREAD_H)
  check_include_file(signal.h HAVE_SIGNAL_H)
  check_include_file(stdbool.h HAVE_STDBOOL_H)
  check_include_file(stddef.h HAVE_STDDEF_H)
  check_include_file(stdint.h HAVE_STDINT_H)
  check_include_file(stdio.h HAVE_STDIO_H)
  check_include_file(stdlib.h HAVE_STDLIB_H)
  check_include_file(strings.h HAVE_STRINGS_H)
  check_include_file(string.h HAVE_STRING_H)
  check_include_file(sys/epoll.h HAVE_SYS_EPOLL_H)
  check_include_file(sys/ioctl.h HAVE_SYS_IOCTL_H)
  check_include_file(sys/random.h HAVE_SYS_RANDOM_H)
  check_include_file(sys/select.h HAVE_SYS_SELECT_H)
  check_include_file(sys/socket.h HAVE_SYS_SOCKET_H)
  check_include_file(sys/stat.h HAVE_SYS_STAT_H)
  check_include_file(sys/sysctl.h HAVE_SYS_SYSCTL_H)
  check_include_file(sys/timerfd.h HAVE_SYS_TIMERFD_H)
  check_include_file(sys/time.h HAVE_SYS_TIME_H)
  check_include_file(sys/types.h HAVE_SYS_TYPES_H)
  check_include_file(sys/uio.h HAVE_SYS_UIO_H)
  check_include_file(sys/unistd.h HAVE_SYS_UNISTD_H)
  check_include_file(sys/wait.h HAVE_SYS_WAIT_H)
  check_include_file(time.h HAVE_TIME_H)
  check_include_file(unistd.h HAVE_UNISTD_H)
  check_include_file(wait.h HAVE_WAIT_H)
  check_include_file(winsock2.h HAVE_WINSOCK2_H)
  check_include_file(ws2tcpip.h HAVE_WS2TCPIP_H)

  # check for functions
  check_function_exists(getaddrinfo HAVE_GETADDRINFO)
  check_function_exists(getentropy HAVE_GETENTROPY)
  check_function_exists(getifaddrs HAVE_GETIFADDRS)
  check_function_exists(getrandom HAVE_GETRANDOM)
  check_function_exists(if_nametoindex HAVE_IF_NAMETOINDEX)
  check_function_exists(inet_pton HAVE_INET_PTON)
  check_function_exists(malloc HAVE_MALLOC)
  check_function_exists(memset HAVE_MEMSET)
  if(MINGW OR WIN32)
    set(CMAKE_REQUIRED_LIBRARIES pthread)
  endif()
  check_function_exists(pthread_mutex_lock HAVE_PTHREAD_MUTEX_LOCK)
  if(MINGW OR WIN32)
    set(CMAKE_REQUIRED_LIBRARIES "")
  endif()
  check_function_exists(random HAVE_RANDOM)
  check_function_exists(select HAVE_SELECT)
  check_function_exists(socket HAVE_SOCKET)
  check_function_exists(strcasecmp HAVE_STRCASECMP)
  check_function_exists(strnlen HAVE_STRNLEN)
  check_function_exists(strrchr HAVE_STRRCHR)

  # check for symbols
  if(WIN32)
    set(HAVE_STRUCT_CMSGHDR 1)
    message(STATUS "setting HAVE_STRUCT_CMSGHDR")
  elseif(${CMAKE_SYSTEM_NAME} STREQUAL QNX)
    set(HAVE_STRUCT_CMSGHDR 0)
  else()
    check_symbol_exists(
        CMSG_FIRSTHDR
        sys/socket.h
        HAVE_STRUCT_CMSGHDR)
  endif()
endif() # ! ZEPHYR_BASE

if(${ENABLE_CLIENT_MODE})
  set(COAP_CLIENT_SUPPORT "1")
  message(STATUS "compiling with client support")
else()
  message(STATUS "compiling without client support")
endif()

if(${ENABLE_SERVER_MODE})
  set(COAP_SERVER_SUPPORT "1")
  message(STATUS "compiling with server support")
else()
  message(STATUS "compiling without server support")
endif()

if(${ENABLE_PROXY_CODE})
  if(${ENABLE_CLIENT_MODE} AND ${ENABLE_SERVER_MODE})
    set(COAP_PROXY_SUPPORT "1")
    message(STATUS "compiling with proxy support")
  else()
    message(
      FATAL_ERROR
        "Both ENABLE_CLIENT_MODE and ENABLE_SERVER_MODE need to be set for ENABLE_PROXY_CODE")
  endif()
else()
  message(STATUS "compiling without proxy support")
endif()

if((${ENABLE_OSCORE}) OR (${WITH_MBEDTLS_OSCORE}))
  set(COAP_OSCORE_SUPPORT "1")
  set(ENABLE_OSCORE ON)
  message(STATUS "compiling with OSCORE support")
  if(${ENABLE_OSCORE_GROUP})
    set(COAP_OSCORE_GROUP_SUPPORT "1")
    message(STATUS "compiling with OSCORE Group support")
  else()
    message(STATUS "compiling without OSCORE Group support")
  endif()

else()
  message(STATUS "compiling without OSCORE support")
  if(${ENABLE_OSCORE_GROUP})
    message(STATUS "compiling with OSCORE Group support ignored - Need OSCORE support")
  endif()
endif()

if(${ENABLE_WS} AND ${ENABLE_TCP})
  set(COAP_WS_SUPPORT "1")
  message(STATUS "compiling with WebSockets support")
else()
  if(${ENABLE_WS})
    set(ENABLE_WS OFF)
    message(STATUS "WebSockets disabled as TCP not enabled")
  endif()
  message(STATUS "compiling without WebSockets support")
endif()

if(${ENABLE_ASYNC})
  set(COAP_ASYNC_SUPPORT "1")
  message(STATUS "compiling with async separate response support")
else()
  message(STATUS "compiling without async separate response support")
endif()

if(${ENABLE_IPV4})
  set(COAP_IPV4_SUPPORT "1")
  message(STATUS "compiling with IPv4 support")
else()
  message(STATUS "compiling without IPv4 support")
endif()

if(${ENABLE_IPV6})
  set(COAP_IPV6_SUPPORT "1")
  message(STATUS "compiling with IPv6 support")
else()
  message(STATUS "compiling without IPv6 support")
endif()

if(LINUX)
if(${ENABLE_AF_LLC})
  if(NOT HAVE_LINUX_LLC_H)
    message(FATAL_ERROR "linux/llc.h is required for LLC socket support")
  endif()
  if(NOT HAVE_NETINET_ETHER_H)
    message(FATAL_ERROR "netinet/ether.h is required for LLC socket support")
  endif()

  set(COAP_AF_LLC_SUPPORT "1")
  message(STATUS "compiling with LLC socket support")
else()
  message(STATUS "compiling without LLC socket support")
endif()
endif()

if(${ENABLE_AF_UNIX})
  set(COAP_AF_UNIX_SUPPORT "1")
  message(STATUS "compiling with Unix socket support")
else()
  message(STATUS "compiling without Unix socket support")
endif()

if(${ENABLE_AF_NO_SOCKET})
  set(COAP_AF_NO_SOCKET_SUPPORT "1")
  message(STATUS "compiling with AF_NO_SOCKET support")
else()
  message(STATUS "compiling without AF_NO_SOCKET support")
endif()

if(${ENABLE_Q_BLOCK})
  set(COAP_Q_BLOCK_SUPPORT "1")
  message(STATUS "compiling with Q-Block (RFC9177) support")
else()
  message(STATUS "compiling without Q-Block (RFC9177) support")
endif()

if(${WITH_OBSERVE_PERSIST})
  set(COAP_WITH_OBSERVE_PERSIST "1")
  message(STATUS "compiling with observe persistence support")
else()
  message(STATUS "compiling without observe persistence support")
endif()

if(${WITH_EPOLL}
   AND HAVE_SYS_EPOLL_H
   AND HAVE_SYS_TIMERFD_H)
  set(COAP_EPOLL_SUPPORT "1")
  message(STATUS "compiling with epoll support")
else()
  if(${WITH_EPOLL})
    set(WITH_EPOLL OFF)
    message(STATUS "epoll disabled as kernel support not available")
  endif()
  message(STATUS "compiling without epoll support")
endif()

if(${ENABLE_THREAD_SAFE})
  set(COAP_THREAD_SAFE "1")
  message(STATUS "compiling with thread safe support")
else()
  set(ENABLE_THREAD_RECURSIVE_LOCK_CHECK OFF)
  set(ENABLE_THREAD_NUM_LOGGING OFF)
endif()

if(${ENABLE_THREAD_RECURSIVE_LOCK_CHECK})
  set(COAP_THREAD_RECURSIVE_CHECK "1")
  message(STATUS "compiling with thread recursive lock detection support")
endif()

if(${ENABLE_THREAD_NUM_LOGGING})
  set(COAP_THREAD_NUM_LOGGING "1")
  message(STATUS "compiling with thread number logging support")
endif()

if(${ENABLE_SMALL_STACK})
  set(COAP_CONSTRAINED_STACK "1")
  message(STATUS "compiling with small stack support")
endif()

if(${MAX_LOGGING_LEVEL} MATCHES "[0-8]")
  set(COAP_MAX_LOGGING_LEVEL ${MAX_LOGGING_LEVEL})
  message(STATUS "compiling with max logging level set to ${MAX_LOGGING_LEVEL}")
else()
  message(STATUS "compiling with max logging level set to none")
endif()

set(WITH_GNUTLS OFF)
set(WITH_OPENSSL OFF)
set(WITH_TINYDTLS OFF)
set(WITH_MBEDTLS OFF)
set(WITH_MBEDTLS_OSCORE OFF)
set(WITH_WOLFSSL OFF)
set(WITH_OPENHITLS OFF)
set(WITH_OPENHITLS_OSCORE OFF)

if(ENABLE_DTLS)
  message(STATUS "compiling with DTLS support")
  if(NOT ((OSCORE_BACKEND STREQUAL "none") OR (OSCORE_BACKEND STREQUAL "")))
    set(DTLS_BACKEND ${OSCORE_BACKEND})
    message(STATUS "OSCORE_BACKEND: ${OSCORE_BACKEND}")
    message(STATUS "Setting DTLS_BACKEND: ${DTLS_BACKEND}")
  else()
    message(STATUS "DTLS_BACKEND: ${DTLS_BACKEND}")
  endif()

  set(DTLS_FOUND OFF)
  if(DTLS_BACKEND STREQUAL "default")
    # try to find a crypto lib and use it, use the first one found
    set(DTLS_REQUIRED "")
  else()
    set(DTLS_REQUIRED REQUIRED)
  endif()

  if((DTLS_BACKEND STREQUAL "gnutls") OR ((DTLS_BACKEND STREQUAL "default") AND (NOT DTLS_FOUND)))
    # libgnutls (e.g. debian libgnutls28-dev)
    find_package(GnuTLS ${DTLS_REQUIRED})
    if(GnuTLS_FOUND)
      set(WITH_GNUTLS ON)
      message(STATUS "compiling with gnutls support")
      set(COAP_WITH_LIBGNUTLS 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${GNUTLS_LIBRARIES})
    endif()
  endif()

  if((DTLS_BACKEND STREQUAL "openssl") OR ((DTLS_BACKEND STREQUAL "default") AND (NOT DTLS_FOUND)))
    # libssl (e.g. debian libssl1.0-dev)
    find_package(OpenSSL ${DTLS_REQUIRED})
    if(OpenSSL_FOUND)
      set(WITH_OPENSSL ON)
      message(STATUS "compiling with openssl support")
      set(COAP_WITH_LIBOPENSSL 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${OPENSSL_LIBRARIES})
    endif()
  endif()

  if((DTLS_BACKEND STREQUAL "wolfssl") OR ((DTLS_BACKEND STREQUAL "default") AND (NOT DTLS_FOUND)))
    # wolfSSL
    find_package(wolfssl ${DTLS_REQUIRED})
    if(wolfssl_FOUND)
      set(WITH_WOLFSSL ON)
      message(STATUS "compiling with wolfssl support")
      set(COAP_WITH_LIBWOLFSSL 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${WOLFSSL_LIBRARIES})
    endif()
  endif()

  if((DTLS_BACKEND STREQUAL "mbedtls") OR ((DTLS_BACKEND STREQUAL "default") AND (NOT DTLS_FOUND)))
    # libmbedtls (e.g. debian libmbedtls-dev)
    find_package(MbedTLS ${DTLS_REQUIRED})
    if(MbedTLS_FOUND)
      set(WITH_MBEDTLS_OSCORE ON)
      message(STATUS "compiling with mbedtls support")
      set(COAP_WITH_LIBMBEDTLS 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${MBEDTLS_LIBRARIES})
    endif()
  endif()

  if((DTLS_BACKEND STREQUAL "tinydtls") OR ((DTLS_BACKEND STREQUAL "default") AND (NOT DTLS_FOUND)))
    if(USE_VENDORED_TINYDTLS)
      message(STATUS "compiling the tinydtls lib")
      add_subdirectory("ext/tinydtls")
      set_target_properties(
        tinydtls
        PROPERTIES
          # for #include <tinydtls/tinydtls.h>; #include "dtls_config.h"; #include "tinydtls.h"
          INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/ext;${tinydtls_BINARY_DIR};${tinydtls_SOURCE_DIR}"
          IMPORTED_LINK_INTERFACE_LANGUAGES "C"
          IMPORTED_LOCATION "${tinydtls_BINARY_DIR}")
      add_library(TinyDTLS::tinydtls ALIAS tinydtls)
      set(TinyDTLS_FOUND TRUE)
      get_target_property(TinyDTLS_VERSION tinydtls VERSION)
    else()
      find_package(TinyDTLS ${DTLS_REQUIRED})
    endif()
    if(TinyDTLS_FOUND)
      set(WITH_TINYDTLS ON)
      message(STATUS "compiling with tinydtls support")
      set(COAP_WITH_LIBTINYDTLS 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${TINYDTLS_LIBRARIES})
    endif()
  endif()

  if((DTLS_BACKEND STREQUAL "openhitls") OR ((DTLS_BACKEND STREQUAL "default") AND (NOT DTLS_FOUND)))
    # libopenhitls
    find_package(openHiTLS ${DTLS_REQUIRED})
    if(openHiTLS_FOUND)
      set(WITH_OPENHITLS_OSCORE ON)
      message(STATUS "compiling with openHiTLS support")
      set(COAP_WITH_LIBOPENHITLS 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${OPENHITLS_LIBRARIES})
    endif()
  endif()

  if(((DTLS_BACKEND STREQUAL "default") OR (DTLS_BACKEND STREQUAL "ignore")) AND (NOT DTLS_FOUND))
    # no crypto lib found
    message(
      FATAL_ERROR
      "cannot find any defined crypto lib, either install one or compile without DTLS support"
    )
  endif()

elseif(NOT ((OSCORE_BACKEND STREQUAL "none") OR (OSCORE_BACKEND STREQUAL "")))

  set(DTLS_BACKEND none)

  if((OSCORE_BACKEND STREQUAL "mbedtls") AND (NOT DTLS_FOUND))
    # libmbedtls (e.g. debian libmbedtls-dev)
    find_package(MbedTLS REQUIRED)
    if(MbedTLS_FOUND)
      set(WITH_MBEDTLS_OSCORE ON)
      message(STATUS "compiling with mbedtls OSCORE support")
      set(COAP_WITH_LIBMBEDTLS_OSCORE 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${MBEDTLS_LIBRARIES})
    endif()
  endif()

  if((OSCORE_BACKEND STREQUAL "openhitls") AND (NOT DTLS_FOUND))
    # libopenhitls
    find_package(openHiTLS REQUIRED)
    if(openHiTLS_FOUND)
      set(WITH_OPENHITLS_OSCORE ON)
      message(STATUS "compiling with openHiTLS OSCORE support")
      set(COAP_WITH_LIBOPENHITLS_OSCORE 1)
      set(DTLS_FOUND ON)
      set(T_DTLS_LIBS ${OPENHITLS_LIBRARIES})
    endif()
  endif()

  if((ZEPHYR_BASE) AND (OSCORE_BACKEND STREQUAL "zephyr") AND (NOT DTLS_FOUND))
    set(WITH_MBEDTLS_OSCORE ON)
    message(STATUS "compiling with mbedtls OSCORE support")
    set(COAP_WITH_LIBMBEDTLS_OSCORE 1)
    set(DTLS_FOUND ON)
  endif()

  if((NOT ZEPHYR_BASE) AND (NOT DTLS_FOUND))
    # no defined crypto lib found
    message(
      FATAL_ERROR
      "cannot find any defined crypto lib for OSCORE backend, either install one or compile without OSCORE support"
    )
  endif()

else()

  set(DTLS_BACKEND none)

endif()

execute_process(COMMAND git describe --tags --dirty --always
		WORKING_DIRECTORY ${CMAKE_CURRENT_LIST_DIR}
                RESULT_VARIABLE USING_GIT
                OUTPUT_VARIABLE LIBCOAP_PACKAGE_BUILD
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET)
if(NOT ${USING_GIT} EQUAL 0)
  set(LIBCOAP_PACKAGE_BUILD ${PROJECT_VERSION})
else()
  set(LIBCOAP_PACKAGE_BUILD "${LIBCOAP_PACKAGE_BUILD}")
endif()

set(PACKAGE_URL "https://libcoap.net/")
set(PACKAGE_NAME "${PROJECT_NAME}")
set(PACKAGE_TARNAME "${PROJECT_NAME}")
set(PACKAGE_STRING "${PROJECT_NAME} ${PROJECT_VERSION}")
set(PACKAGE_VERSION "${PROJECT_VERSION}")
set(PACKAGE_BUGREPORT "libcoap-developers@lists.sourceforge.net")
set(LIBCOAP_PACKAGE_VERSION "${PACKAGE_VERSION}")
set(LIBCOAP_PACKAGE_URL "${PACKAGE_URL}")
set(LIBCOAP_PACKAGE_NAME "${PACKAGE_NAME}")
set(LIBCOAP_PACKAGE_STRING "${PACKAGE_STRING}")
set(LIBCOAP_PACKAGE_BUGREPORT "${PACKAGE_BUGREPORT}")

message(STATUS "")
message(STATUS "libcoap Configuration Summary:")
message(STATUS "")
message(STATUS "PACKAGE VERSION..................${PACKAGE_VERSION}")
message(STATUS "PACKAGE SOURCE...................${LIBCOAP_PACKAGE_BUILD}")
message(STATUS "LIBRARY API VERSION..............${LIBCOAP_API_VERSION}")
message(STATUS "LIBRARY ABI VERSION..............${LIBCOAP_ABI_VERSION}")
message(STATUS "ENABLE_DTLS:.....................${ENABLE_DTLS}")
message(STATUS "ENABLE_TCP:......................${ENABLE_TCP}")
message(STATUS "ENABLE_IPV4:.....................${ENABLE_IPV4}")
message(STATUS "ENABLE_IPV6:.....................${ENABLE_IPV6}")
if(LINUX)
message(STATUS "ENABLE_AF_LLC:...................${ENABLE_AF_LLC}")
endif()
message(STATUS "ENABLE_AF_UNIX:..................${ENABLE_AF_UNIX}")
message(STATUS "ENABLE_AF_NO_SOCKET:.............${ENABLE_AF_NO_SOCKET}")
message(STATUS "ENABLE_WEBSOCKETS:...............${ENABLE_WS}")
message(STATUS "ENABLE_Q_BLOCK:..................${ENABLE_Q_BLOCK}")
message(STATUS "ENABLE_CLIENT_MODE:..............${ENABLE_CLIENT_MODE}")
message(STATUS "ENABLE_SERVER_MODE:..............${ENABLE_SERVER_MODE}")
message(STATUS "ENABLE_OSCORE:...................${ENABLE_OSCORE}")
message(STATUS "ENABLE_OSCORE_GROUP:.............${ENABLE_OSCORE_GROUP}")
message(STATUS "ENABLE_ASYNC:....................${ENABLE_ASYNC}")
message(STATUS "ENABLE_THREAD_SAFE:..............${ENABLE_THREAD_SAFE}")
message(STATUS "ENABLE_THREAD_RECURSIVE_CHECK....${ENABLE_THREAD_RECURSIVE_LOCK_CHECK}")
message(STATUS "ENABLE_THREAD_NUM_LOGGING........${ENABLE_THREAD_NUM_LOGGING}")
message(STATUS "ENABLE_DOCS:.....................${ENABLE_DOCS}")
message(STATUS "ENABLE_EXAMPLES:.................${ENABLE_EXAMPLES}")
message(STATUS "ENABLE_SANITIZER:................${ENABLE_SANITIZER}")
message(STATUS "ENABLE_SANITIZER_TSAN:...........${ENABLE_SANITIZER_TSAN}")
message(STATUS "DTLS_BACKEND:....................${DTLS_BACKEND}")
if(NOT ENABLE_DTLS)
message(STATUS "OSCORE_BACKEND:..................${OSCORE_BACKEND}")
endif()
message(STATUS "WITH_GNUTLS:.....................${WITH_GNUTLS}")
message(STATUS "WITH_TINYDTLS:...................${WITH_TINYDTLS}")
message(STATUS "WITH_OPENSSL:....................${WITH_OPENSSL}")
message(STATUS "WITH_WOLFSSL:....................${WITH_WOLFSSL}")
message(STATUS "WITH_MBEDTLS:....................${WITH_MBEDTLS}")
message(STATUS "WITH_MBEDTLS_OSCORE:.............${WITH_MBEDTLS_OSCORE}")
message(STATUS "WITH_OPENHITLS:..................${WITH_OPENHITLS}")
message(STATUS "WITH_OPENHITLS_OSCORE:...........${WITH_OPENHITLS_OSCORE}")
message(STATUS "HAVE_LIBTINYDTLS:................${TinyDTLS_VERSION}")
message(STATUS "HAVE_LIBGNUTLS:..................${GNUTLS_VERSION}")
message(STATUS "HAVE_LIBOPENSSL:.................${OPENSSL_VERSION}")
message(STATUS "HAVE_LIBWOLFSSL:.................${wolfssl_VERSION}")
message(STATUS "HAVE_LIBMBEDTLS:.................${MbedTLS_VERSION}")
message(STATUS "HAVE_LIBOPENHITLS:...............${openHiTLS_VERSION}")
message(STATUS "WITH_EPOLL:......................${WITH_EPOLL}")
message(STATUS "WITH_OBSERVE_PERSIST:............${WITH_OBSERVE_PERSIST}")
message(STATUS "BUILD_SHARED_LIBS:...............${BUILD_SHARED_LIBS}")
message(STATUS "MAX_LOGGING_LEVEL:...............${MAX_LOGGING_LEVEL}")
message(STATUS "WARNING_TO_ERROR:................${WARNING_TO_ERROR}")
message(STATUS "CMAKE_C_COMPILER:................${CMAKE_C_COMPILER}")
message(STATUS "CMAKE_CXX_COMPILER_ID:...........${CMAKE_CXX_COMPILER_ID}")
message(STATUS "CMAKE_BUILD_TYPE:................${CMAKE_BUILD_TYPE}")
message(STATUS "CMAKE_SYSTEM_PROCESSOR:..........${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "CMAKE_HOST_SYSTEM_NAME:..........${CMAKE_HOST_SYSTEM_NAME}")
message(STATUS "CMAKE_GENERATOR:.................${CMAKE_GENERATOR}")
message(STATUS "")

set(top_srcdir "${CMAKE_CURRENT_LIST_DIR}")
set(top_builddir "${CMAKE_CURRENT_BINARY_DIR}")
if(ENABLE_TCP)
  set(COAP_DISABLE_TCP 0)
else(ENABLE_TCP)
  set(COAP_DISABLE_TCP 1)
endif(ENABLE_TCP)

# Get rid of any previously built coap.h now that it is provided
if(NOT "${CMAKE_CURRENT_LIST_DIR}" STREQUAL "${CMAKE_CURRENT_BINARY_DIR}")
  if(EXISTS ${CMAKE_CURRENT_BINARY_DIR}/include/coap${LIBCOAP_API_VERSION}/coap.h)
    message(
      FATAL_ERROR
        "${CMAKE_CURRENT_BINARY_DIR}/include/coap${LIBCOAP_API_VERSION}/coap.h exists and needs to be deleted")
  endif()
endif()

# creates config header file in build directory
configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake_coap_config.h.in
               ${CMAKE_CURRENT_BINARY_DIR}/coap_config.h)

configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake_coap_defines.h.in
               ${CMAKE_CURRENT_BINARY_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_defines.h)

# Build the libcoap-3.pc file
set(prefix ${CMAKE_INSTALL_PREFIX})
set(exec_prefix "\${prefix}")
set(libdir "\${prefix}/lib")
set(includedir "\${prefix}/include")
# Installed .pc must not contain build-host library paths
set(DTLS_LIBS "")
foreach(dtls_lib ${T_DTLS_LIBS})
  if(dtls_lib MATCHES "/lib([^/]+)\\.(so|a|dylib)$")
    list(APPEND DTLS_LIBS "-l${CMAKE_MATCH_1}")
  else()
    list(APPEND DTLS_LIBS "${dtls_lib}")
  endif()
endforeach()
string(REPLACE ";" " " DTLS_LIBS "${DTLS_LIBS}")

configure_file(${CMAKE_CURRENT_LIST_DIR}/libcoap-3.pc.in
               ${CMAKE_CURRENT_BINARY_DIR}/libcoap-3.pc @ONLY)

#
# sources
#

target_sources(
  ${COAP_LIBRARY_NAME}
  PRIVATE ${CMAKE_CURRENT_LIST_DIR}/src/coap_address.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_asn1.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_async.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_block.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_cache.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_debug.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_dgrm_posix.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_dtls.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_encode.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_event.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_io.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_io_posix.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_layers.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_mem.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_net.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_netif.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_notls.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_option.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_oscore.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_pdu.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_prng.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_proxy.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_resource.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_session.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_sha1.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_str.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_strm_posix.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_subscribe.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_threadsafe.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_time.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_uri.c
          ${CMAKE_CURRENT_LIST_DIR}/src/coap_ws.c
          # no need to parse those files if we do not need them
          $<$<BOOL:${COAP_WITH_LIBOPENSSL}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_openssl.c>
          $<$<BOOL:${COAP_WITH_LIBWOLFSSL}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_wolfssl.c>
          $<$<BOOL:${COAP_WITH_LIBTINYDTLS}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_tinydtls.c>
          $<$<BOOL:${COAP_WITH_LIBGNUTLS}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_gnutls.c>
          $<$<BOOL:${COAP_WITH_LIBMBEDTLS}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_mbedtls.c>
          $<$<BOOL:${COAP_WITH_LIBMBEDTLS_OSCORE}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_mbedtls.c>
          $<$<BOOL:${COAP_WITH_LIBOPENHITLS}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_openhitls.c>
          $<$<BOOL:${COAP_WITH_LIBOPENHITLS_OSCORE}>:${CMAKE_CURRENT_LIST_DIR}/src/coap_openhitls.c>
          # needed for OSCORE if enabled
          $<$<BOOL:${COAP_OSCORE_SUPPORT}>:${CMAKE_CURRENT_LIST_DIR}/src/oscore/oscore.c>
          $<$<BOOL:${COAP_OSCORE_SUPPORT}>:${CMAKE_CURRENT_LIST_DIR}/src/oscore/oscore_cbor.c>
          $<$<BOOL:${COAP_OSCORE_SUPPORT}>:${CMAKE_CURRENT_LIST_DIR}/src/oscore/oscore_context.c>
          $<$<BOOL:${COAP_OSCORE_SUPPORT}>:${CMAKE_CURRENT_LIST_DIR}/src/oscore/oscore_cose.c>
          $<$<BOOL:${COAP_OSCORE_SUPPORT}>:${CMAKE_CURRENT_LIST_DIR}/src/oscore/oscore_crypto.c>
          # headers
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/libcoap.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_address.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_async.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_block.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_cache.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_debug.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_dtls.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_encode.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_event.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_io.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_mem.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_net.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_option.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_pdu.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_prng.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_proxy.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_resource.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_session.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_str.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_subscribe.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_supported.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_time.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_uri.h
          ${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}/coap_ws.h)
target_include_directories(
  ${COAP_LIBRARY_NAME}
  PUBLIC # config headers are generated during configuration time
         $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/>
         $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include/>
         $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include/>
         $<INSTALL_INTERFACE:include/>)
target_link_libraries(
  ${COAP_LIBRARY_NAME}
  PUBLIC $<$<BOOL:${COAP_WITH_LIBOPENSSL}>:OpenSSL::SSL>
         $<$<BOOL:${COAP_WITH_LIBGNUTLS}>:GnuTLS::GnuTLS>
         $<$<BOOL:${COAP_WITH_LIBTINYDTLS}>:TinyDTLS::tinydtls>
         $<$<BOOL:${COAP_WITH_LIBMBEDTLS}>:MbedTLS::mbedtls>
         $<$<BOOL:${COAP_WITH_LIBMBEDTLS_OSCORE}>:MbedTLS::mbedtls>
         $<$<BOOL:${COAP_WITH_LIBWOLFSSL}>:wolfssl::wolfssl>
         $<$<BOOL:${COAP_WITH_LIBOPENHITLS}>:openHiTLS::openhitls>
         $<$<BOOL:${COAP_WITH_LIBOPENHITLS_OSCORE}>:openHiTLS::openhitls>
         $<$<BOOL:${WIN32}>:ws2_32>
         $<$<BOOL:${WIN32}>:iphlpapi>
         $<$<BOOL:${MINGW}>:pthread>)

target_compile_options(
  ${COAP_LIBRARY_NAME}
  PUBLIC -DLIBCOAP_PACKAGE_BUILD="${LIBCOAP_PACKAGE_BUILD}")

if(ZEPHYR_BASE)
  # Zephyr >= v4.4:
  if(DEFINED CONFIG_MBEDTLS_CONFIG_FILE)
    target_compile_options(${COAP_LIBRARY_NAME}
      PUBLIC -DMBEDTLS_CONFIG_FILE="${CONFIG_MBEDTLS_CONFIG_FILE}" -I${ZEPHYR_MBEDTLS_CMAKE_DIR}/configs)
  # Zephyr < v4.4:
  elseif(DEFINED CONFIG_MBEDTLS_CFG_FILE)
    target_compile_options(${COAP_LIBRARY_NAME}
      PUBLIC -DMBEDTLS_CONFIG_FILE="${CONFIG_MBEDTLS_CFG_FILE}" -I${ZEPHYR_MBEDTLS_CMAKE_DIR}/configs)
  else()
    message(WARNING "No usable MBEDTLS config Kconfig symbol found")
  endif()
endif() # ! ZEPHYR_BASE

add_library(
  ${PROJECT_NAME}::${COAP_LIBRARY_NAME}
  ALIAS
  ${COAP_LIBRARY_NAME})

#
# tests
#

if(ENABLE_TESTS)
  add_executable(
    testdriver
    ${CMAKE_CURRENT_LIST_DIR}/tests/testdriver.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_common.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_encode.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_encode.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_block.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_block.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_error_response.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_error_response.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_no_socket.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_no_socket.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_options.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_options.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_oscore.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_oscore.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_pdu.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_pdu.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_proxy.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_proxy.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_sendqueue.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_sendqueue.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_session.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_session.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_tls.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_tls.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_uri.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_uri.h
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_wellknown.c
    ${CMAKE_CURRENT_LIST_DIR}/tests/test_wellknown.h)
  # tests require libcunit (e.g. debian libcunit1-dev)
  find_package(CUnit REQUIRED)
  target_link_libraries(testdriver PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME}
                                          CUnit::cunit)
  include(CTest)
  add_test(NAME Tests COMMAND testdriver)
endif()

#
# examples
#

if(ENABLE_EXAMPLES)
  # Examples are only built when the library mode they depend on is enabled,
  # otherwise their link step fails with undefined references.
  if(ENABLE_CLIENT_MODE)
    add_executable(coap-client ${CMAKE_CURRENT_LIST_DIR}/examples/coap-client.c)
    target_link_libraries(coap-client
                          PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME})
  endif()

  if(ENABLE_SERVER_MODE)
    add_executable(coap-rd ${CMAKE_CURRENT_LIST_DIR}/examples/coap-rd.c)
    target_include_directories(coap-rd
      PRIVATE
           $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include/coap${LIBCOAP_API_VERSION}>)
    target_link_libraries(coap-rd PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME})

    add_executable(coap-server ${CMAKE_CURRENT_LIST_DIR}/examples/coap-server.c)
    target_link_libraries(coap-server
                          PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME})
  endif()

  if(NOT WIN32 AND NOT MINGW)
    if(ENABLE_SERVER_MODE)
      add_executable(etsi_iot_01 ${CMAKE_CURRENT_LIST_DIR}/examples/etsi_iot_01.c)
      target_link_libraries(etsi_iot_01
                            PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME})

      add_executable(oscore-interop-server
                     ${CMAKE_CURRENT_LIST_DIR}/examples/oscore-interop-server.c)
      target_link_libraries(oscore-interop-server
                            PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME})
    endif()

    if(ENABLE_CLIENT_MODE)
      add_executable(tiny ${CMAKE_CURRENT_LIST_DIR}/examples/tiny.c)
      target_link_libraries(tiny PUBLIC ${PROJECT_NAME}::${COAP_LIBRARY_NAME})
    endif()
  endif()
endif()

#
# docs
#

if(ENABLE_DOCS)
  find_package(Doxygen)

  if(Doxygen_FOUND)
    # set input and output files
    set(DOXYGEN_IN ${CMAKE_CURRENT_SOURCE_DIR}/doc/Doxyfile.in)
    set(DOXYGEN_OUT ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile)

    # Make necessary temporary directories
    file(MAKE_DIRECTORY  ${CMAKE_CURRENT_BINARY_DIR}/doc/man_tmp)
    file(MAKE_DIRECTORY  ${CMAKE_CURRENT_BINARY_DIR}/doc/man_html)

    # request to configure the file
    configure_file(
      ${DOXYGEN_IN}
      ${DOXYGEN_OUT}
      @ONLY)

    # note the option ALL which allows to build the docs together with the
    # application
    add_custom_target(
      doc_doxygen ALL
      COMMAND ${DOXYGEN_EXECUTABLE} -u > $<IF:$<PLATFORM_ID:Windows>,NUL,/dev/null> 2>&1
      COMMAND ${DOXYGEN_EXECUTABLE} ${DOXYGEN_OUT}
      WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
      COMMENT "Generating API documentation with Doxygen"
      VERBATIM)

    message(STATUS "Setup up the Doxygen documentation build")

  else(Doxygen_FOUND)
    message(
      WARNING
        "Doxygen need to be installed to generate the doxygen documentation")
  endif(Doxygen_FOUND)

endif()

#
# install
#

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(LIBCOAP_CONFIG_INSTALL_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/${PROJECT_NAME})
install(
  TARGETS ${COAP_LIBRARY_NAME}
  EXPORT ${PROJECT_NAME}Targets
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT lib
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT lib)

if(NOT ZEPHYR_BASE)
install(
  EXPORT ${PROJECT_NAME}Targets
  DESTINATION ${LIBCOAP_CONFIG_INSTALL_DIR}
  NAMESPACE ${PROJECT_NAME}::
  COMPONENT dev)
endif() # ! ZEPHYR_BASE

configure_package_config_file(
  cmake/Config.cmake.in
  ${PROJECT_NAME}Config.cmake
  INSTALL_DESTINATION
  ${LIBCOAP_CONFIG_INSTALL_DIR})

write_basic_package_version_file(
  ${PROJECT_NAME}ConfigVersion.cmake
  COMPATIBILITY SameMajorVersion)

install(
  FILES ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Config.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}ConfigVersion.cmake
  DESTINATION ${LIBCOAP_CONFIG_INSTALL_DIR}
  COMPONENT dev)

install(
  FILES ${CMAKE_CURRENT_BINARY_DIR}/libcoap-3.pc
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
  COMPONENT dev)

install(
  DIRECTORY ${CMAKE_CURRENT_LIST_DIR}/include/
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  COMPONENT dev
  FILES_MATCHING
  PATTERN "*.h"
  PATTERN "*_internal.h" EXCLUDE
  PATTERN "oscore*" EXCLUDE)

install(
  DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/include/
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  COMPONENT dev
  FILES_MATCHING
  PATTERN "*.h")

if(ENABLE_EXAMPLES)
  if(ENABLE_CLIENT_MODE)
    install(
      TARGETS coap-client
      DESTINATION ${CMAKE_INSTALL_BINDIR}
      COMPONENT dev)
  endif()

  if(ENABLE_SERVER_MODE)
    install(
      TARGETS coap-server coap-rd
      DESTINATION ${CMAKE_INSTALL_BINDIR}
      COMPONENT dev)
  endif()

  if(NOT WIN32 AND NOT MINGW)
    if(ENABLE_SERVER_MODE)
      install(
        TARGETS etsi_iot_01 oscore-interop-server
        DESTINATION ${CMAKE_INSTALL_BINDIR}
        COMPONENT dev)
    endif()

    if(ENABLE_CLIENT_MODE)
      install(
        TARGETS tiny
        DESTINATION ${CMAKE_INSTALL_BINDIR}
        COMPONENT dev)
    endif()
  endif()
endif()
