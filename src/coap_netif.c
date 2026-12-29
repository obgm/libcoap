/*
 * coap_netif.c -- Netif functions for libcoap
 *
 * Copyright (C) 2023-2026 Jon Shallow <supjps-libcoap@jpshallow.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see README for terms
 * of use.
 */

/**
 * @file coap_netif.c
 * @brief CoAP Netif handling functions
 */

#include "coap3/coap_libcoap_build.h"
#include "coap3/coap_session_internal.h"

/*
 * return 1 netif still in use.
 *        0 netif no longer available.
 */
int
coap_netif_available(coap_session_t *session) {
  return session->sock.flags != COAP_SOCKET_EMPTY;
}

#if COAP_AF_NO_SOCKET_SUPPORT
/*
 * An AF_NO_SOCKET session or endpoint has no socket: its bytes are carried by
 * the application, through the handlers set by
 * coap_set_no_socket_ops().
 */
static int
coap_netif_no_socket_ok(void) {
  if (!coap_no_socket_ops.write) {
    coap_log_warn("AF_NO_SOCKET: coap_set_no_socket_ops() not called\n");
    return 0;
  }
  return 1;
}

/* The application's pointer for the link of a session */
static coap_ns_link_t
coap_netif_no_socket_id(const coap_session_t *session) {
  return coap_address_get_no_socket_id(&session->addr_info.remote);
}

#if COAP_CLIENT_SUPPORT
/*
 * Sets up the addresses of a client session to @p server, and asks the
 * application to open its link.
 *
 * return 1 link open.
 *        0 link being opened (COAP_SOCKET_WANT_CONNECT set).
 *       -1 failure.
 */
static int
coap_netif_no_socket_connect(coap_session_t *session,
                             const coap_address_t *local_if,
                             const coap_address_t *server) {
  int ret = 1;

  if (!coap_netif_no_socket_ok())
    return -1;
  coap_address_set_no_socket(&session->addr_info.remote,
                             coap_address_get_no_socket_id(server));
  coap_address_set_no_socket(&session->addr_info.local,
                             coap_address_get_no_socket_id(local_if));
  session->sock.fd = COAP_INVALID_SOCKET;
  if (coap_no_socket_ops.connect)
    coap_lock_callback_ret(ret,
                           coap_no_socket_ops.connect(session,
                                                      coap_netif_no_socket_id(session)));
  if (ret < 0) {
    coap_log_debug("*  %s: netif: application could not open link\n",
                   coap_session_str(session));
    return -1;
  }
  return ret > 0 ? 1 : 0;
}
#endif /* COAP_CLIENT_SUPPORT */

#if COAP_SERVER_SUPPORT
static int
coap_netif_no_socket_listen(coap_endpoint_t *endpoint,
                            const coap_address_t *listen_addr) {
  int ret = 1;

  if (!coap_netif_no_socket_ok())
    return 0;
  coap_address_set_no_socket(&endpoint->bind_addr,
                             coap_address_get_no_socket_id(listen_addr));
  endpoint->sock.fd = COAP_INVALID_SOCKET;
  /* Nothing to wait for: the application passes in what it receives */
  endpoint->sock.flags |= COAP_SOCKET_NOT_EMPTY | COAP_SOCKET_BOUND;
  if (coap_no_socket_ops.listen) {
    coap_lock_callback_ret(ret,
                           coap_no_socket_ops.listen(endpoint,
                                                     coap_address_get_no_socket_id(listen_addr)));
    if (ret != 1) {
      coap_log_debug("coap_new_endpoint: netif: application could not listen on link\n");
      return 0;
    }
  }
  return 1;
}
#endif /* COAP_SERVER_SUPPORT */
#endif /* COAP_AF_NO_SOCKET_SUPPORT */

#if COAP_SERVER_SUPPORT
/*
 * return 1 netif still in use.
 *        0 netif no longer available.
 */
int
coap_netif_available_ep(coap_endpoint_t *endpoint) {
  return endpoint->sock.flags != COAP_SOCKET_EMPTY;
}

int
coap_netif_dgrm_listen(coap_endpoint_t *endpoint,
                       const coap_address_t *listen_addr) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(listen_addr))
    return coap_netif_no_socket_listen(endpoint, listen_addr);
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (!coap_socket_bind_udp(&endpoint->sock, listen_addr,
                            &endpoint->bind_addr)) {
    return 0;
  }
  endpoint->sock.flags |= COAP_SOCKET_NOT_EMPTY | COAP_SOCKET_BOUND | COAP_SOCKET_WANT_READ;
  return 1;
}
#endif /* COAP_SERVER_SUPPORT */

#if COAP_CLIENT_SUPPORT
int
coap_netif_dgrm_connect(coap_session_t *session, const coap_address_t *local_if,
                        const coap_address_t *server, int default_port) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(server)) {
    if (coap_netif_no_socket_connect(session, local_if, server) < 0)
      return 0;
    session->sock.flags |= COAP_SOCKET_CONNECTED;
    return 1;
  }
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (!coap_socket_connect_udp(&session->sock, local_if, server,
                               default_port,
                               &session->addr_info.local,
                               &session->addr_info.remote)) {
    return 0;
  }
  return 1;
}
#endif /* COAP_CLIENT_SUPPORT */

/*
 * dgram
 * return +ve Number of bytes written.
 *         -1 Error error in errno).
 *         -2 ICMP error response
 */
ssize_t
coap_netif_dgrm_read(coap_session_t *session, coap_packet_t *packet) {
  ssize_t bytes_read;
  int keep_errno;

  bytes_read = coap_socket_recv(&session->sock, packet);
  keep_errno = errno;
  if (bytes_read == -1) {
    coap_log_debug("*  %s: netif: failed to read % " PRIdS " bytes (%s (%d)) state %d\n",
                   coap_session_str(session), packet->length,
                   coap_socket_strerror(), keep_errno, session->state);
    errno = keep_errno;
  } else if (bytes_read == -2) {
#ifdef HAVE_LINUX_ERRQUEUE_H
    coap_icmp_info_t *info = (coap_icmp_info_t *)packet->payload;

    if (session->last_data_write && session->last_data_write->length >= info->length) {
      if (memcmp(session->last_data_write->s, &info[1], info->length) == 0) {
        /* There is a match - need to handle failure */
        coap_log_debug("*  %s: netif: failed to read % " PRIdS " bytes (%s (%d)) state %d\n",
                       coap_session_str(session), packet->length,
                       coap_socket_strerror(), keep_errno, session->state);
        return -2;
      }
    }
#endif /* HAVE_LINUX_ERRQUEUE_H */
    bytes_read = -1;
  } else if (bytes_read > 0) {
    coap_ticks(&session->last_rx_tx);
    memcpy(&session->addr_info, &packet->addr_info,
           sizeof(session->addr_info));
    coap_log_debug("*  %s: netif: recv %4" PRIdS " bytes\n",
                   coap_session_str(session), bytes_read);
  }
  return bytes_read;
}

#if COAP_SERVER_SUPPORT
/*
 * dgram
 * return +ve Number of bytes written.
 *         -1 Error error in errno).
 *         -2 ICMP error response
 */
ssize_t
coap_netif_dgrm_read_ep(coap_endpoint_t *endpoint, coap_packet_t *packet) {
  ssize_t bytes_read;
  int keep_errno;

  bytes_read = coap_socket_recv(&endpoint->sock, packet);
  keep_errno = errno;
  if (bytes_read == -1) {
    if (errno != EAGAIN) {
      coap_log_debug("*  %s: netif: failed to read % " PRIdS " bytes (%s)\n",
                     coap_endpoint_str(endpoint), packet->length,
                     coap_socket_strerror());
      errno = keep_errno;
    }
  } else if (bytes_read > 0) {
    /* Let the caller do the logging as session available by then */
  }
  return bytes_read;
}
#endif /* COAP_SERVER_SUPPORT */

/*
 * dgram
 * return +ve Number of bytes written.
 *         -1 Error error in errno).
 */
ssize_t
coap_netif_dgrm_write(coap_session_t *session, const uint8_t *data,
                      size_t datalen) {
  ssize_t bytes_written;
  int keep_errno;

  coap_socket_t *sock = &session->sock;
#if COAP_SERVER_SUPPORT
  if (sock->flags == COAP_SOCKET_EMPTY) {
    if (session->endpoint != NULL)
      sock = &session->endpoint->sock;
  }
#endif /* COAP_SERVER_SUPPORT */

  bytes_written = coap_socket_send(sock, session, data, datalen);
  keep_errno = errno;
  if (bytes_written <= 0) {
    coap_log_debug("*  %s: netif: failed to send % " PRIdS " bytes (%s (%d)) state %d\n",
                   coap_session_str(session), datalen,
                   coap_socket_strerror(), errno, session->state);
    errno = keep_errno;
  } else {
    coap_ticks(&session->last_rx_tx);
    if (bytes_written == (ssize_t)datalen)
      coap_log_debug("*  %s: netif: sent %4" PRIdS " bytes\n",
                     coap_session_str(session), bytes_written);
    else
      coap_log_debug("*  %s: netif: sent %4" PRIdS " of %4" PRIdS " bytes\n",
                     coap_session_str(session), bytes_written, datalen);
  }
#ifdef HAVE_LINUX_ERRQUEUE_H
  if (session->type == COAP_SESSION_TYPE_CLIENT) {
    coap_delete_str_const(session->last_data_write);
    session->last_data_write = coap_new_str_const(data, datalen);
  }
#endif /* HAVE_LINUX_ERRQUEUE_H */
  return bytes_written;
}

void
coap_netif_dgrm_close(coap_session_t *session) {
  if (coap_netif_available(session))
    coap_socket_dgrm_close(&session->sock);
}

#if !COAP_DISABLE_TCP
#if COAP_SERVER_SUPPORT
int
coap_netif_strm_listen(coap_endpoint_t *endpoint,
                       const coap_address_t *listen_addr) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(listen_addr))
    return coap_netif_no_socket_listen(endpoint, listen_addr);
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (!coap_socket_bind_tcp(&endpoint->sock, listen_addr,
                            &endpoint->bind_addr)) {
    return 0;
  }
  endpoint->sock.flags |= COAP_SOCKET_NOT_EMPTY | COAP_SOCKET_BOUND |
                          COAP_SOCKET_WANT_ACCEPT;
  return 1;
}

int
coap_netif_strm_accept(coap_endpoint_t *endpoint, coap_session_t *session, void *extra) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(&endpoint->bind_addr)) {
    /* extra is the remote address passed to coap_no_socket_received() */
    coap_address_set_no_socket(&session->addr_info.remote,
                               coap_address_get_no_socket_id((const coap_address_t *)extra));
    coap_address_copy(&session->addr_info.local, &endpoint->bind_addr);
    session->sock.fd = COAP_INVALID_SOCKET;
    session->sock.flags |= COAP_SOCKET_NOT_EMPTY | COAP_SOCKET_CONNECTED;
    return 1;
  }
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (!coap_socket_accept_tcp(&endpoint->sock, &session->sock,
                              &session->addr_info.local,
                              &session->addr_info.remote, extra)) {
    return 0;
  }
  session->sock.flags |= COAP_SOCKET_NOT_EMPTY | COAP_SOCKET_CONNECTED |
                         COAP_SOCKET_WANT_READ;
  return 1;
}
#endif /* COAP_SERVER_SUPPORT */

#if COAP_CLIENT_SUPPORT
int
coap_netif_strm_connect1(coap_session_t *session,
                         const coap_address_t *local_if,
                         const coap_address_t *server, int default_port) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(server)) {
    int ret = coap_netif_no_socket_connect(session, local_if, server);

    if (ret < 0)
      return 0;
    /* As for a socket, reads and writes may be done while connecting */
    session->sock.flags |= COAP_SOCKET_CONNECTED;
    if (ret == 0)
      session->sock.flags |= COAP_SOCKET_WANT_CONNECT;
    return 1;
  }
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (!coap_socket_connect_tcp1(&session->sock, local_if, server,
                                default_port,
                                &session->addr_info.local,
                                &session->addr_info.remote)) {
    return 0;
  }
  return 1;
}

int
coap_netif_strm_connect2(coap_session_t *session) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(&session->addr_info.remote)) {
    /* The application has said its link is open (coap_no_socket_writable()) */
    session->sock.flags &= ~(COAP_SOCKET_WANT_CONNECT | COAP_SOCKET_CAN_CONNECT);
    return 1;
  }
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (!coap_socket_connect_tcp2(&session->sock,
                                &session->addr_info.local,
                                &session->addr_info.remote)) {
    return 0;
  }
  return 1;
}
#endif /* COAP_CLIENT_SUPPORT */

/*
 * strm
 * return >=0 Number of bytes read.
 *         -1 Error (error in errno).
 */
ssize_t
coap_netif_strm_read(coap_session_t *session, uint8_t *data, size_t datalen) {
  ssize_t bytes_read = coap_socket_read(&session->sock, data, datalen);
  int keep_errno = errno;

  if (bytes_read >= 0) {
    coap_log_debug("*  %s: netif: read %4" PRIdS " bytes\n",
                   coap_session_str(session), bytes_read);
  } else if (bytes_read == -1 && errno != EAGAIN) {
    coap_log_debug("*  %s: netif: failed to receive any bytes (%s) state %d\n",
                   coap_session_str(session), coap_socket_strerror(), session->state);
    session->sock.flags |= COAP_SOCKET_READ_FAIL;
    errno = keep_errno;
    if (errno == ECONNRESET) {
      coap_netif_strm_close(session);
      errno = keep_errno;
    }
  }
  return bytes_read;
}

/*
 * strm
 * return +ve Number of bytes written.
 *         -1 Error (error in errno).
 */
ssize_t
coap_netif_strm_write(coap_session_t *session, const uint8_t *data,
                      size_t datalen) {
  ssize_t bytes_written = coap_socket_write(&session->sock, data, datalen);
  int keep_errno = errno;

  if (bytes_written <= 0) {
    coap_log_debug("*  %s: netif: failed to send % " PRIdS " bytes (%s) state %d\n",
                   coap_session_str(session), datalen,
                   coap_socket_strerror(), session->state);
    errno = keep_errno;
    if (errno == ECONNRESET || errno == EPIPE) {
      coap_netif_strm_close(session);
      errno = keep_errno;
    }
  } else {
    coap_ticks(&session->last_rx_tx);
    if (bytes_written == (ssize_t)datalen)
      coap_log_debug("*  %s: netif: sent %4" PRIdS " bytes\n",
                     coap_session_str(session), bytes_written);
    else
      coap_log_debug("*  %s: netif: sent %4" PRIdS " of %4" PRIdS " bytes\n",
                     coap_session_str(session), bytes_written, datalen);
  }
  return bytes_written;
}

void
coap_netif_strm_close(coap_session_t *session) {
  if (coap_netif_available(session))
    coap_socket_strm_close(&session->sock);
}
#endif /* COAP_DISABLE_TCP */

#if COAP_SERVER_SUPPORT
void
coap_netif_close_ep(coap_endpoint_t *endpoint) {
#if COAP_AF_NO_SOCKET_SUPPORT
  if (coap_is_af_no_socket(&endpoint->bind_addr)) {
    endpoint->sock.flags = COAP_SOCKET_EMPTY;
    return;
  }
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
  if (COAP_PROTO_NOT_RELIABLE(endpoint->proto)) {
    coap_socket_dgrm_close(&endpoint->sock);
#if ! COAP_DISABLE_TCP
  } else {
    coap_socket_strm_close(&endpoint->sock);
#endif /* ! COAP_DISABLE_TCP */
  }
}
#endif /* COAP_SERVER_SUPPORT */

#if COAP_AF_NO_SOCKET_SUPPORT
void
coap_netif_no_socket_lfunc(coap_layer_func_t lfunc[COAP_LAYER_LAST]) {
  int i;

  if (!COAP_THREAD_SAFE_LOAD(coap_no_socket_ops.write)) {
    static volatile int reported = 0;

    if (!COAP_THREAD_SAFE_LOAD(reported)) {
      coap_log_warn("coap_set_no_socket_ops() not called\n");
      COAP_THREAD_SAFE_STORE(reported, 1);
    }
    return;
  }

  /*
   * Whichever layer is the lowest for the protocol (SESSION for UDP and TCP,
   * WS for WS, TLS for DTLS, TLS and WSS) has the socket Netif functions.
   */
  for (i = 0; i < COAP_LAYER_LAST; i++) {
    /* There is no coap_netif_dgrm_read at present */
    if (lfunc[i].l_write == coap_netif_dgrm_write) {
      lfunc[i].l_write = coap_netif_no_socket_dgrm_write;
    }
    if (lfunc[i].l_close == coap_netif_dgrm_close) {
      lfunc[i].l_close = coap_netif_no_socket_dgrm_close;
    }
#if !COAP_DISABLE_TCP
    if (lfunc[i].l_read == coap_netif_strm_read) {
      lfunc[i].l_read = coap_netif_no_socket_strm_read;
    }
    if (lfunc[i].l_write == coap_netif_strm_write) {
      lfunc[i].l_write = coap_netif_no_socket_strm_write;
    }
    if (lfunc[i].l_close == coap_netif_strm_close) {
      lfunc[i].l_close = coap_netif_no_socket_strm_close;
    }
#endif /* !COAP_DISABLE_TCP */
  }
}

/*
 * dgram (application's link)
 * return +ve Number of bytes written.
 *          0 No data written.
 *         -1 Error.
 */
ssize_t
coap_netif_no_socket_dgrm_write(coap_session_t *session, const uint8_t *data,
                                size_t datalen) {
  ssize_t bytes_written;

  coap_lock_callback_ret(bytes_written,
                         coap_no_socket_ops.write(session,
                                                  coap_netif_no_socket_id(session),
                                                  data, datalen));
  if (bytes_written > 0 && (size_t)bytes_written != datalen) {
    /* A datagram goes whole or not at all */
    bytes_written = -1;
  }
  if (bytes_written <= 0) {
    coap_log_debug("*  %s: netif: failed to send %" PRIuS " bytes state %d\n",
                   coap_session_str(session), datalen, session->state);
  } else {
    coap_ticks(&session->last_rx_tx);
    coap_log_debug("*  %s: netif: sent %4" PRIdS " bytes\n",
                   coap_session_str(session), bytes_written);
  }
  return bytes_written;
}

void
coap_netif_no_socket_dgrm_close(coap_session_t *session) {
  /* A server session shares its endpoint's link, which it does not close */
  if (coap_netif_available(session)) {
    session->sock.flags = COAP_SOCKET_EMPTY;
    if (coap_no_socket_ops.close)
      coap_lock_callback(coap_no_socket_ops.close(session,
                                                  coap_netif_no_socket_id(session)));
  }
}

#if !COAP_DISABLE_TCP
/*
 * strm (application's stream)
 * return >=0 Number of bytes read.
 */
ssize_t
coap_netif_no_socket_strm_read(coap_session_t *session, uint8_t *data,
                               size_t datalen) {
  size_t bytes_read = session->ns_rx_len < datalen ?
                      session->ns_rx_len : datalen;

  if (bytes_read > 0) {
    memcpy(data, session->ns_rx_data, bytes_read);
    session->ns_rx_data += bytes_read;
    session->ns_rx_len -= bytes_read;
    coap_log_debug("*  %s: netif: read %4" PRIuS " bytes\n",
                   coap_session_str(session), bytes_read);
  }
  if (bytes_read < datalen)
    session->sock.flags &= ~COAP_SOCKET_CAN_READ;
  return (ssize_t)bytes_read;
}

/*
 * strm (application's stream)
 * return +ve Number of bytes written.
 *          0 No data written.
 *         -1 Error.
 */
ssize_t
coap_netif_no_socket_strm_write(coap_session_t *session, const uint8_t *data,
                                size_t datalen) {
  ssize_t bytes_written;

  session->sock.flags &= ~(COAP_SOCKET_WANT_WRITE | COAP_SOCKET_CAN_WRITE);
  if (!coap_netif_available(session))
    return -1;
  /*
   * A coap_no_socket_received() from inside the write handler keeps its
   * bytes rather than reading them here, in the middle of a write.
   */
  session->ns_in_write = 1;
  coap_lock_callback_ret(bytes_written,
                         coap_no_socket_ops.write(session,
                                                  coap_netif_no_socket_id(session),
                                                  data, datalen));
  session->ns_in_write = 0;
  if (bytes_written < 0 || (size_t)bytes_written > datalen) {
    coap_log_debug("*  %s: netif: failed to send %" PRIuS " bytes state %d\n",
                   coap_session_str(session), datalen, session->state);
    /* The stream has gone, as a socket has on a reset */
    coap_netif_no_socket_strm_close(session);
    return -1;
  }
  if ((size_t)bytes_written < datalen)
    session->sock.flags |= COAP_SOCKET_WANT_WRITE;
  if (bytes_written > 0) {
    coap_ticks(&session->last_rx_tx);
    if (bytes_written == (ssize_t)datalen)
      coap_log_debug("*  %s: netif: sent %4" PRIdS " bytes\n",
                     coap_session_str(session), bytes_written);
    else
      coap_log_debug("*  %s: netif: sent %4" PRIdS " of %4" PRIuS " bytes\n",
                     coap_session_str(session), bytes_written, datalen);
  }
  return bytes_written;
}

void
coap_netif_no_socket_strm_close(coap_session_t *session) {
  if (coap_netif_available(session)) {
    session->sock.flags = COAP_SOCKET_EMPTY;
    session->ns_rx_len = 0;
    coap_free_type(COAP_STRING, session->ns_rx_buf);
    session->ns_rx_buf = NULL;
    session->ns_rx_buf_len = 0;
    session->ns_rx_buf_size = 0;
    if (coap_no_socket_ops.close)
      coap_lock_callback(coap_no_socket_ops.close(session,
                                                  coap_netif_no_socket_id(session)));
  }
}
#endif /* !COAP_DISABLE_TCP */
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
