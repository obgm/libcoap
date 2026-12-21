#!/bin/bash
#
# This script is to build different options against Client, Server,
# CLient-Server and Proxy builds.
#

MODE=$1

LOPTS="-j4"

CONFIGURE_OPTS="--disable-silent-rules --disable-documentation --enable-examples --disable-tests --disable-dtls --enable-silent-rules"

case $MODE in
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
    echo "Mode '$MODE' is not defined"
    echo "Need one of Client-Only Server-Only Client-Server and Proxy"
    echo "$0 <option>"
    exit 1
    ;;
esac

#
# Check with / without assert()
#
for A in "--disable-assert" "--enable-assert" ; do
  #
  # Check with / without epoll()
  #
  for B in "--without-epoll" "--with-epoll" ; do
    #
    # Check with / without epoll()
    #
    for C in "--disable-tcp" "--enable-tcp" ; do
      C_OPTS="$CONFIGURE_OPTS $A $B $C"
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
