#!/bin/bash
#
# This script is to build different options against Client, Server,
# CLient-Server and Proxy builds.
#

TYPE=$1
EPOLL=$2
ASSERT=$3

LOPTS="-j4"

CONFIGURE_OPTS="--enable-option-checking --disable-silent-rules --disable-documentation --enable-examples --disable-tests --disable-dtls --enable-silent-rules"

case $TYPE in
  Client-Only)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --enable-client-mode --disable-server-mode --disable-proxy-mode"
    ;;
  Server-Only)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --disable-client-mode --enable-server-mode --disable-proxy-mode"
    ;;
  Client-Server)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --enable-client-mode --enable-server-mode --disable-proxy-mode"
    ;;
  Proxy)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --enable-client-mode --enable-server-mode --enable-proxy-mode"
    ;;
  *)
    echo "Type '$TYPE' is not defined"
    echo "Need one of Client-Only Server-Only Client-Server and Proxy"
    echo "$0 <Type> <Epoll> <Assert>"
    exit 1
    ;;
esac

case $EPOLL in
  Epoll)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --with-epoll"
    ;;
  Sockets)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --without-epoll"
    ;;
  *)
    echo "Epoll '$EPOLL' is not defined"
    echo "Need one of Epoll and Sockets"
    echo "$0 <Type> <Epoll> <Assert>"
    exit 1
    ;;
esac

case $ASSERT in
  NoAsserts)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --disable-assert"
    ;;
  Asserts)
    CONFIGURE_OPTS="$CONFIGURE_OPTS --enable-assert"
    ;;
  *)
    echo "Assert '$ASSERT' is not defined"
    echo "Need one of NoAsserts and Asserts"
    echo "$0 <Type> <Epoll> <Assert>"
    exit 1
    ;;
esac

#
# Check with / without threads()
#
for A in "--enable-thread-safe --disable-thread-recursive-lock-detection" "--enable-thread-safe --enable-thread-recursive-lock-detection" "--disable-thread-safe" ; do
  #
  # Check with / without oscore()
  #
  for B in "--disable-oscore --disable-oscore-group" "--enable-oscore --disable-oscore-group" "--enable-oscore-group"; do
    #
    # Check with / without tcp()
    #
    for C in "--disable-tcp" "--enable-tcp" ; do
      #
      # different IP support
      #
      for D in "--enable-ipv4 --disable-ipv6" "--disable-ipv4 --enable-ipv6" "--enable-ipv4 --enable-ipv6"; do
        C_OPTS="$CONFIGURE_OPTS $A $B $C $D"
        #
        # Build libcoap with the specified options
        #
        echo "./configure $C_OPTS"
        ./configure $C_OPTS > /dev/null 2>&1
        make $LOPTS EXTRA_CFLAGS=-Werror
        if [ $? != 0 ] ; then
          exit 1
        fi
      done
    done
  done
done
