/*
 * coap_session_internal.h -- Structures, Enums & Functions that are not
 * exposed to application programming
 *
 * Copyright (C) 2010-2026 Olaf Bergmann <bergmann@tzi.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see README for terms
 * of use.
 */

/**
 * @file coap_session_internal.h
 * @brief CoAP session internal information
 */

#ifndef COAP_SESSION_INTERNAL_H_
#define COAP_SESSION_INTERNAL_H_

#include "coap_ws_internal.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef COAP_DEFAULT_SESSION_TIMEOUT
#define COAP_DEFAULT_SESSION_TIMEOUT 300
#endif /* !COAP_DEFAULT_SESSION_TIMEOUT */

#ifndef COAP_PARTIAL_SESSION_TIMEOUT_TICKS
#define COAP_PARTIAL_SESSION_TIMEOUT_TICKS (30 * COAP_TICKS_PER_SECOND)
#endif /* COAP_PARTIAL_SESSION_TIMEOUT_TICKS */

#ifndef COAP_DEFAULT_SESSION_MAX_HANDSHAKES
#define COAP_DEFAULT_SESSION_MAX_HANDSHAKES 100
#endif /* COAP_DEFAULT_SESSION_MAX_HANDSHAKES */

#ifndef COAP_DEFAULT_SESSION_MAX_IDLE
#define COAP_DEFAULT_SESSION_MAX_IDLE  0
#endif /* DEFAULT_SESSION_MAX_IDLE */

#ifndef COAP_DEFAULT_MAX_SERVER_SESSIONS
#define COAP_DEFAULT_MAX_SERVER_SESSIONS 1000
#endif /* COAP_DEFAULT_MAX_SERVER_SESSIONS */

#ifndef COAP_DEFAULT_MAX_CLIENT_SESSIONS
#define COAP_DEFAULT_MAX_CLIENT_SESSIONS 1000
#endif /* COAP_DEFAULT_MAX_CLIENT_SESSIONS */

#ifndef COAP_DEFAULT_FIRST_TIMEOUT
#define COAP_DEFAULT_FIRST_TIMEOUT 5
#endif /* COAP_DEFAULT_FIRST_TIMEOUT */

#ifndef COAP_MAX_FIRST_TIMEOUT
#define COAP_MAX_FIRST_TIMEOUT 86400UL
#endif /* COAP_MAX_FIRST_TIMEOUT */

/**
 * @ingroup internal_api
 * @defgroup session_internal Sessions
 * Internal API for handling Sessions
 * @{
 */

/**
 * Only used for servers for hashing incoming packets. Cannot have local IP
 * address as this may be an initial multicast and subsequent unicast address
 */
struct coap_addr_hash_t {
  coap_address_t remote;       /**< remote address and port */
  uint16_t lport;              /**< local port */
  coap_proto_t proto;          /**< CoAP protocol */
};

typedef enum {
  COAP_OSCORE_B_2_NONE = 0,
  COAP_OSCORE_B_2_STEP_1,
  COAP_OSCORE_B_2_STEP_2,
  COAP_OSCORE_B_2_STEP_3,
  COAP_OSCORE_B_2_STEP_4,
  COAP_OSCORE_B_2_STEP_5,
} COAP_OSCORE_B_2_STEP;

/**
 * coap_ext_token_check_t values
 */
typedef enum coap_ext_token_check_t {
  COAP_EXT_T_NOT_CHECKED = 0, /**< Not checked */
  COAP_EXT_T_CHECKED,         /**< Token size valid */
  COAP_EXT_T_CHECKING,        /**< Token size check request sent */
} coap_ext_token_check_t;

#ifndef COAP_MAX_PING_FAILURES
#define COAP_MAX_PING_FAILURES 3
#endif

/*
 * Upper bound for PDUs queued on session->doing_first_pdu while the client
 * waits for the first exchange (OSCORE confirmation, Extended Token probe,
 * Q-Block probe, etc.). Override before including libcoap headers if needed.
 */
#ifndef COAP_DOING_FIRST_MAX_QUEUE
#define COAP_DOING_FIRST_MAX_QUEUE 4
#endif /* COAP_DOING_FIRST_MAX_QUEUE */

#if COAP_CLIENT_SUPPORT
typedef struct coap_retry_response_t {
  struct coap_retry_response_t *next;
  coap_tick_t expires;
  coap_mid_t mid;
} coap_retry_response_t;
#endif /* COAP_CLIENT_SUPPORT */

/**
 * Abstraction of virtual session that can be attached to coap_context_t
 * (client) or coap_endpoint_t (server).
 */
struct coap_session_t {
  coap_proto_t proto;               /**< protocol used */
  coap_session_type_t type;         /**< client or server side socket */
  coap_session_state_t state;       /**< current state of relationship with
                                         peer */
  unsigned ref;                     /**< reference count from queues */
  unsigned hold_in_use;             /**< depth of work in progress on the
                                         session (coap_session_hold_lkd()) */
  uint8_t disconnect_pending;       /**< Set if a disconnect is deferred
                                         until the session is no longer in
                                         use */
  uint8_t disconnecting;            /**< Set while the session is being
                                         disconnected */
  coap_nack_reason_t disconnect_reason; /**< reason for the pending
                                             disconnect */
  size_t tls_overhead;              /**< overhead of TLS layer */
  size_t mtu;                       /**< path or CSM mtu (xmt) */
  size_t csm_rcv_mtu;               /**< CSM mtu (rcv) */
  coap_addr_hash_t addr_hash;  /**< Address hash for server incoming packets */
  UT_hash_handle hh;
  coap_addr_tuple_t addr_info;      /**< remote/local address info */
#if COAP_CLIENT_SUPPORT
  coap_address_t local_reconnect;   /**< local address to initiate reconnect from */
#endif /* COAP_CLIENT_SUPPORT */
  int ifindex;                      /**< interface index */
#if COAP_SERVER_SUPPORT
  unsigned ref_subscriptions;       /**< reference count of current subscriptions */
  unsigned ref_proxy_subs;          /**< reference count of current proxy subscriptions */
#endif /* COAP_SERVER_SUPPORT */
  coap_socket_t sock;               /**< socket object for the session, if
                                         any */
#if COAP_SERVER_SUPPORT
  coap_endpoint_t *endpoint;        /**< session's endpoint */
#endif /* COAP_SERVER_SUPPORT */
  coap_context_t *context;          /**< session's context */
#if COAP_ASYNC_SUPPORT
  size_t async_count;               /**< Number of pending asynchronous requests */
#endif /* COAP_ASYNC_SUPPORT */
  void *tls;                        /**< security parameters */
  uint16_t tx_mid;                  /**< the last message id that was used in
                                         this session */
  uint8_t con_active;               /**< Active CON request sent */
  uint8_t csm_block_supported;      /**< CSM TCP blocks supported */
  coap_mid_t last_ping_mid;         /**< the last keepalive message id that was
                                         used in this session */
  coap_queue_t *delayqueue;         /**< list of delayed messages waiting to
                                         be sent */
  coap_queue_t *delayqueue_tail;    /**< tail of delayqueue for O(1) append */
  coap_lg_xmit_t *lg_xmit;          /**< list of large transmissions */
#if COAP_CLIENT_SUPPORT
  coap_lg_crcv_t *lg_crcv;       /**< Client list of expected large receives */
#endif /* COAP_CLIENT_SUPPORT */
#if COAP_SERVER_SUPPORT
  coap_lg_srcv_t *lg_srcv;       /**< Server list of expected large receives */
#endif /* COAP_SERVER_SUPPORT */
  size_t partial_write;             /**< if > 0 indicates number of bytes
                                         already written from the pdu at the
                                         head of sendqueue */
  uint8_t read_header[8];           /**< storage space for header of incoming
                                         message header */
  size_t partial_read;              /**< if > 0 indicates number of bytes
                                        already read for an incoming message */
  coap_pdu_t *partial_pdu;          /**< incomplete incoming pdu */
  coap_tick_t last_rx_tx;
  coap_tick_t last_tx_rst;
  coap_tick_t last_ping;
  coap_tick_t last_pong;
  coap_tick_t csm_tx;
  coap_dtls_cpsk_t cpsk_setup_data; /**< client provided PSK initial setup
                                         data */
  coap_bin_const_t *psk_identity;   /**< If client, this field contains the
                                      current identity for server; When this
                                      field is NULL, the current identity is
                                      contained in cpsk_setup_data

                                      If server, this field contains the client
                                      provided identity.

                                      Value maintained internally */
  coap_bin_const_t *psk_key;        /**< If client, this field contains the
                                      current pre-shared key for server;
                                      When this field is NULL, the current
                                      key is contained in cpsk_setup_data

                                      If server, this field contains the
                                      client's current key.

                                      Value maintained internally */
  coap_bin_const_t *psk_hint;       /**< If client, this field contains the
                                      server provided identity hint.

                                      If server, this field contains the
                                      current hint for the client; When this
                                      field is NULL, the current hint is
                                      contained in context->spsk_setup_data

                                      Value maintained internally */
  void *app_data;                     /**< application-specific data */
  coap_app_data_free_callback_t app_cb; /**< call-back to release app_data */
  coap_fixed_point_t ack_timeout;   /**< timeout waiting for ack
                                         (default 2.0 secs) */
  coap_fixed_point_t ack_random_factor; /**< ack random factor backoff (default
                                             1.5) */
  uint16_t max_retransmit;          /**< maximum re-transmit count
                                         (default 4) */
  uint16_t nstart;                  /**< maximum concurrent confirmable xmits
                                         (default 1) */
  coap_fixed_point_t default_leisure; /**< Mcast leisure time
                                           (default 5.0 secs) */
  uint32_t probing_rate;            /**< Max transfer wait when remote is not
                                         responding (default 1 byte/sec) */
#if COAP_Q_BLOCK_SUPPORT
  uint16_t max_payloads;            /**< maximum Q-BlockX payloads before delay
                                         (default 10) */
  uint16_t non_max_retransmit;      /**< maximum Q-BlockX non re-transmit count
                                         (default 4) */
  coap_fixed_point_t non_timeout;   /**< Q-BlockX timeout waiting for response
                                         (default 2.0 secs) */
  coap_fixed_point_t non_receive_timeout;  /**< Q-BlockX receive timeout before
                                         requesting missing packets.
                                         (default 4.0 secs) */
  coap_fixed_point_t non_probing_wait_base; /**< Q-BlockX max wait time base
                                              while probing
                                             (default 247.0 secs) */
  coap_fixed_point_t non_partial_timeout; /**< Q-BlockX time to wait before
                                           discarding partial data for a body.
                                           (default 247.0 secs) */
#endif /* COAP_Q_BLOCK_SUPPORT */
  unsigned int dtls_timeout_count;      /**< dtls setup retry counter */
  int dtls_event;                       /**< Tracking any (D)TLS events on this
                                             session */
  uint32_t tx_rtag;               /**< Next Request-Tag number to use */
  uint32_t block_mode;           /**< Zero or more COAP_BLOCK_ or'd options */
  uint8_t csm_bert_rem_support;  /**< CSM TCP BERT blocks supported (remote) */
  uint8_t csm_bert_loc_support;  /**< CSM TCP BERT blocks supported (local) */
#if COAP_CLIENT_SUPPORT
  uint8_t doing_first;            /**< Set if doing client's first request */
#endif /* COAP_CLIENT_SUPPORT */
  uint8_t proxy_session;        /**< Set if this is an ongoing proxy session */
  uint8_t delay_recursive;        /**< Set if in coap_client_delay_first() */
  uint8_t no_observe_cancel;      /**< Set if do not cancel observe on session
                                       close */
  uint8_t csm_not_seen;           /**< Set if timeout waiting for CSM */
#if COAP_OSCORE_SUPPORT
  uint8_t oscore_encryption;      /**< OSCORE is used for this session  */
  COAP_OSCORE_B_2_STEP b_2_step;  /**< Appendix B.2 negotiation step */
  oscore_recipient_ctx_t *recipient_ctx; /**< OSCORE recipient context
                                              for session */
  oscore_association_t *associations; /**< OSCORE set of response
                                           associations */
  uint64_t oscore_r2;             /**< R2 for RFC8613 Appendix B.2 */
  coap_str_const_t *b_2_retransmit_token; /**< Copy of token when doing B.2 */
#endif /* COAP_OSCORE_SUPPORT */
#if COAP_WS_SUPPORT
  coap_ws_state_t *ws;            /**< WS state */
  coap_str_const_t *ws_host;      /**< Host to use in WS Request */
#endif /* COAP_WS_SUPPORT */
#if COAP_OSCORE_SUPPORT
  uint8_t doing_b_1_2;            /**< Set if doing RFC8613 B.1.2 */
#endif /* COAP_OSCORE_SUPPORT */
  volatile uint8_t max_token_checked; /**< Check for max token size
                                           coap_ext_token_check_t */
  uint8_t is_dtls13;              /**< Set if session is DTLS1.3 */
#if COAP_CLIENT_SUPPORT
  uint8_t negotiated_cid;         /**< Set for a client if CID negotiated */
  uint8_t doing_send_recv;        /**< Set if coap_send_recv() active */
  uint8_t session_failed;         /**< Set if session failed and can try re-connect */
  uint8_t client_initiated;       /**< Session initially started as a client */
  uint8_t retry_count;           /**< Number of retries trying to re-connect */
  coap_tick_t doing_first_timeout; /**< If doing_first, when to timeout */
  coap_pdu_t *doing_first_pdu;    /**< If doing fist, PDU to retry sending */
  coap_retry_response_t *retry_responses; /**< Recently handled retry response MIDs */
#endif /* COAP_CLIENT_SUPPORT */
  uint8_t no_path_abbrev;         /**< Set is remote does not support Uri-Path-Abbrev */
  coap_mid_t remote_test_mid;     /**< mid used for checking remote
                                       support */
  uint32_t max_token_size;        /**< Largest token size supported RFC8974 */
  uint64_t tx_token;              /**< Next token number to use */
  coap_bin_const_t *last_token;   /** last token used to make a request */
  coap_bin_const_t *echo;         /**< Echo value to send with next request */
  coap_mid_t last_resp_mid;       /**< The last response mid that has been
                                       been processed */
  uint8_t last_resp_ack;          /**< Set if last_resp_mid came in an ACK */
  coap_response_t last_con_handler_res; /**< The result of calling the response handler
                                       of the last CON */
#if COAP_SERVER_SUPPORT
  coap_bin_const_t *client_cid;   /**< Contains client CID or NULL */
  coap_addr_tuple_t cid_addr_info; /**< Address the last CID record came from */
  uint8_t cid_addr_pending;       /**< Set if cid_addr_info is to be used once
                                       the record is authenticated */
  coap_mid_t last_req_mid_non;    /**< The last request mid that has been
                                       been processed for a NON request*/
  coap_pdu_t *last_resp_pdu;      /**< Cached copy of last ACK response PDU */
#endif /* COAP_SERVER_SUPPORT */
#if COAP_CLIENT_SUPPORT
  coap_pdu_t *resp_pdu;           /**< PDU returned in coap_send_recv() call */
  coap_bin_const_t *req_token;    /**< Token in request pdu of coap_send_recv() */
#endif /* COAP_CLIENT_SUPPORT */
#if COAP_PROXY_SUPPORT
  coap_proxy_entry_t *proxy_entry; /**< Pointer to upstream server */
  coap_proxy_server_list_t *server_list; /**< Used for proxy internal session */
#endif /* COAP_PROXY_SUPPORT */
  uint64_t rl_ticks_per_packet;   /**< If not 0, rate limit NON to ticks per packet */
  coap_tick_t last_tx;            /**< Last time a ratelimited packet is sent */
  uint8_t is_rate_limiting;       /**< Currently NON rate limiting */
  uint32_t ping_failed;           /**< Ping failure count */
#ifdef HAVE_LINUX_ERRQUEUE_H
  coap_str_const_t *last_data_write; /**< Last sent data to check against ICMP
                                          responses */
#endif /* HAVE_LINUX_ERRQUEUE_H */
#if COAP_AF_NO_SOCKET_SUPPORT
  const uint8_t *ns_rx_data;      /**< Bytes passed to coap_no_socket_received()
                                       not yet read (AF_NO_SOCKET stream) */
  size_t ns_rx_len;               /**< Length of ns_rx_data */
  uint8_t *ns_rx_buf;             /**< Received bytes kept while the session
                                       was in use, read when it no longer is */
  size_t ns_rx_buf_len;           /**< Length of ns_rx_buf in use */
  size_t ns_rx_buf_size;          /**< Allocated size of ns_rx_buf */
  uint8_t ns_in_write;            /**< Set while the application's write
                                       handler runs */
#endif /* COAP_AF_NO_SOCKET_SUPPORT */
};

#if COAP_AF_NO_SOCKET_SUPPORT
/** Set if the session's bytes are carried by the application (AF_NO_SOCKET) */
#define COAP_SESSION_IS_NO_SOCKET(s) \
  ((s)->addr_info.remote.addr.sa.sa_family == AF_NO_SOCKET)
#else /* ! COAP_AF_NO_SOCKET_SUPPORT */
#define COAP_SESSION_IS_NO_SOCKET(s) 0
#endif /* ! COAP_AF_NO_SOCKET_SUPPORT */

#if COAP_SERVER_SUPPORT
/**
 * Abstraction of virtual endpoint that can be attached to coap_context_t. The
 * keys (port, bind_addr) must uniquely identify this endpoint.
 */
struct coap_endpoint_t {
  struct coap_endpoint_t *next;
  coap_context_t *context;        /**< endpoint's context */
  coap_proto_t proto;             /**< protocol used on this interface */
  uint16_t default_mtu;           /**< default mtu for this interface */
  coap_socket_t sock;             /**< socket object for the interface, if
                                       any */
  coap_address_t bind_addr;       /**< local interface address */
  coap_session_t *sessions;       /**< hash table or list of active sessions */

  void *app_data;                       /**< application-specific data */
  coap_app_data_free_callback_t app_cb; /**< call-back to release app_data */
};
#endif /* COAP_SERVER_SUPPORT */

coap_fixed_point_t coap_multi_fixed_fixed(coap_fixed_point_t fp1,
                                          coap_fixed_point_t fp2);

coap_fixed_point_t coap_multi_fixed_uint(coap_fixed_point_t fp1,
                                         uint32_t u2);

coap_fixed_point_t coap_add_fixed_fixed(coap_fixed_point_t fp1,
                                        coap_fixed_point_t fp2);

coap_fixed_point_t coap_add_fixed_uint(coap_fixed_point_t fp1,
                                       uint32_t u2);

coap_fixed_point_t coap_sub_fixed_uint(coap_fixed_point_t fp1,
                                       uint32_t u2);

coap_fixed_point_t coap_div_fixed_uint(coap_fixed_point_t fp1, uint32_t u2);

coap_fixed_point_t coap_get_non_timeout_random(coap_session_t *session);

coap_tick_t coap_get_non_timeout_random_ticks(coap_session_t *session);


/**
 * Notify session transport has just connected and CSM exchange can now start.
 *
 * @param session The CoAP session.
 */
void coap_session_send_csm(coap_session_t *session);

/**
 * Notify session that it has just connected or reconnected.
 *
 * @param session The CoAP session.
 */
void coap_session_connected(coap_session_t *session);

/**
 * Notify session that it has failed.  This cleans up any outstanding / queued
 * transmissions, observations etc..
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 * @param reason The reason why the session was disconnected.
 */
void coap_session_disconnected_do_it_lkd(coap_session_t *session,
                                         coap_nack_reason_t reason);

/**
 * Send a ping message for the session.
 * @param session The CoAP session.
 *
 * Note: This function must be called in the locked state.
 *
 * @return COAP_INVALID_MID if there is an error
 */
coap_mid_t coap_session_send_ping_lkd(coap_session_t *session);

/**
 * Refresh the session's current Identity Hint (PSK).
 * Note: A copy of @p psk_hint is maintained in the session by libcoap.
 *
 * @param session  The current coap_session_t object.
 * @param psk_hint If NULL, the Identity Hint will revert to the
 *                 initial Identity Hint used at session setup.
 *
 * @return @c 1 if successful, else @c 0.
 */
int coap_session_refresh_psk_hint(coap_session_t *session,
                                  const coap_bin_const_t *psk_hint);

/**
 * Refresh the session's current pre-shared key (PSK).
 * Note: A copy of @p psk_key is maintained in the session by libcoap.
 *
 * @param session  The current coap_session_t object.
 * @param psk_key  If NULL, the pre-shared key will revert to the
 *                 initial pre-shared key used at session setup.
 *
 * @return @c 1 if successful, else @c 0.
 */
int coap_session_refresh_psk_key(coap_session_t *session,
                                 const coap_bin_const_t *psk_key);

/**
 * Refresh the session's current pre-shared identity (PSK).
 * Note: A copy of @p psk_identity is maintained in the session by libcoap.
 *
 * @param session  The current coap_session_t object.
 * @param psk_identity  If NULL, the pre-shared identity will revert to the
 *                 initial pre-shared key used as session setup.
 *
 * @return @c 1 if successful, else @c 0.
 */
int coap_session_refresh_psk_identity(coap_session_t *session,
                                      const coap_bin_const_t *psk_identity);

#if COAP_SERVER_SUPPORT
/**
 * Creates a new server session for the specified endpoint.
 * @param ctx The CoAP context.
 * @param ep An endpoint where an incoming connection request is pending.
 * @param extra Available for use by any underlying network stack.
 *
 * @return A new CoAP session or NULL if failed. Call coap_session_release_lkd to
 * add to unused queue.
 */
coap_session_t *coap_new_server_session(coap_context_t *ctx,
                                        coap_endpoint_t *ep,
                                        void *extra);
#endif /* COAP_SERVER_SUPPORT */

/**
 * Layer function interface for layer below session accept/connect being
 * established. This function initiates a CSM request for reliable protocols,
 * or coap_session_connect() for un-reliable protocols.
 *
 * @param session Session that the lower layer accept/connect was done on.
 *
 */
void coap_session_establish(coap_session_t *session);

/**
 * Increment reference counter on a session.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 * @return same as session
 */
coap_session_t *coap_session_reference_lkd(coap_session_t *session);

/**
 * Set the session type to client. Typically used in a call-home server.
 * The session initially needs to be of type COAP_SESSION_TYPE_SERVER,
 * which is then made COAP_SESSION_TYPE_CLIENT.
 * Note: If this function is successful, the session reference count is
 * incremented and a subsequent coap_session_release() taking the
 * reference count to 0 will cause the (now client) session to be freed off.
 * Note: This function will fail for a DTLS server type session if done before
 * the ClientHello is seen.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 * @param report_changed 1 if to report change (at COAP_LOG_DEBUG), else 0.
 *
 * @return @c 1 if updated, @c 0 on failure.
 */
int coap_session_set_type_client_lkd(coap_session_t *session, int report_changed);

/**
 * Set the session type to server. Typically used in a call-home environment
 * where the 'server' initiates a client connection to the 'client' followed
 * by 'client' then taking over the client role.
 * The session initially needs to be of type COAP_SESSION_TYPE_CLIENT,
 * which is then made COAP_SESSION_TYPE_SERVER.
 * Note: If this function is successful, the session reference count is
 * decremented (to balance out with a client starting with a reference count of
 * 1) so the session acts like a normal server session that may idle timeout.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 *
 * @return @c 1 if updated, @c 0 on failure.
 */
int coap_session_set_type_server_lkd(coap_session_t *session);

/**
 * Decrement reference counter on a session.
 * Note that the session may be deleted as a result and should not be used
 * after this call.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 */
void coap_session_release_lkd(coap_session_t *session);

/**
 * Mark the session as in use for a unit of work (reading and dispatching
 * received data, timeout handling, a notification) and take a reference on
 * it.
 *
 * While the session is in use, the session is not disconnected straight
 * away (see coap_session_disconnected_lkd()), so that
 * what is still being worked on (lg_xmit, lg_crcv, lg_srcv, observers, TLS
 * data) is not freed off under the caller. Units of work may be nested.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 */
void coap_session_hold_lkd(coap_session_t *session);

/**
 * End a unit of work started by coap_session_hold_lkd(). When the outermost
 * unit of work ends, any deferred disconnect is done, and
 * then the reference is released. The session may be deleted as a result
 * and should not be used after this call.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 */
void coap_session_unhold_lkd(coap_session_t *session);

/**
 * The session is to be disconnected (a send on it has failed, the peer or
 * the (D)TLS layer has closed it, ...).
 * If the session is in use, the disconnect is deferred until it is no longer
 * in use and nothing more is sent on the session until then, else the
 * session is disconnected straight away.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 * @param reason The reason why the session is to be disconnected.
 */
void coap_session_disconnected_lkd(coap_session_t *session,
                                   coap_nack_reason_t reason);

/**
 * Send a pdu according to the session's protocol. This function returns
 * the number of bytes that have been transmitted, or a value less than zero
 * on error.
 *
 * @param session          Session to send pdu on.
 * @param pdu              The pdu to send.
 *
 * @return                 The number of bytes written on success, or a value
 *                         less than zero on error.
 */
ssize_t coap_session_send_pdu(coap_session_t *session, coap_pdu_t *pdu);

ssize_t coap_session_delay_pdu(coap_session_t *session, coap_pdu_t *pdu,
                               coap_queue_t *node);

#if COAP_SERVER_SUPPORT
/**
 * Lookup the server session for the packet received on an endpoint, or create
 * a new one.
 *
 * @param endpoint Active endpoint the packet was received on.
 * @param packet Received packet.
 * @param now The current time in ticks.
 * @return The CoAP session or @c NULL if error.
 */
coap_session_t *coap_endpoint_get_session(coap_endpoint_t *endpoint,
                                          const coap_packet_t *packet, coap_tick_t now);

/**
 * Move the server session to the address that a DTLS Connection ID record
 * was received from. Only to be called once that record has been
 * authenticated (decrypted) by the DTLS layer.
 *
 * @param session The server session.
 */
void coap_session_cid_update_addr(coap_session_t *session);

/**
 * Create a new endpoint for communicating with peers.
 *
 * Note: This function must be called in the locked state.
 *
 * @param context     The coap context that will own the new endpoint,
 * @param listen_addr Address the endpoint will listen for incoming requests
 *                    on or originate outgoing requests from. Use NULL to
 *                    specify that no incoming request will be accepted and
 *                    use a random endpoint.
 * @param proto       Protocol used on this endpoint,
 *
 * @return The new endpoint or @c NULL on failure.
 */
coap_endpoint_t *coap_new_endpoint_lkd(coap_context_t *context, const coap_address_t *listen_addr,
                                       coap_proto_t proto);

/**
 * Release an endpoint and all the structures associated with it.
 *
 * Note: This function must be called in the locked state.
 *
 * @param endpoint The endpoint to release.
 */
void coap_free_endpoint_lkd(coap_endpoint_t *endpoint);

#endif /* COAP_SERVER_SUPPORT */

/**
 * Get maximum acceptable receive PDU size
 *
 * @param session The CoAP session.
 * @return maximum PDU size, not including header (but including token).
 */
size_t coap_session_max_pdu_rcv_size(const coap_session_t *session);

/**
 * Get maximum acceptable PDU size
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The CoAP session.
 *
 * @return maximum PDU size, not including header (but including token).
 */
size_t coap_session_max_pdu_size_lkd(const coap_session_t *session);

/**
 * Creates a new client session to the designated server, with PSK credentials
 * along with app_data information (as per coap_session_set_app_data2()) and
 * optional WebSockets host (as per coap_ws_set_host_request()) to remove timing
 * window call-back instead of doing
 *   coap_new_client_session();
 *   coap_session_set_app_data2();
 * or
 *   coap_new_client_session();
 *   coap_ws_set_host_request();
 *
 * Note: This function must be called in the locked state.
 *
 * @param ctx The CoAP context.
 * @param local_if Address of local interface. It is recommended to use NULL to let
 *                 the operating system choose a suitable local interface. If an
 *                 address is specified, the port number should be zero, which means
 *                 that a free port is automatically selected.
 * @param server The server's address. If the port number is zero, the default port
 *               for the protocol will be used.
 * @param proto Protocol.
 * @param app_data The pointer to the application data to store or NULL.
 * @param callback The optional release call-back for app_data on session
 *                 removal or NULL.
 * @param ws_host If proto is COAP_PROTO_WS or COAP_PROTO_WSS, then set the
 *                Host parameter accordingly.
 *
 * @return A new CoAP session or NULL if failed. Call coap_session_release_lkd to free.
 */
coap_session_t *coap_new_client_session3_lkd(coap_context_t *ctx,
                                             const coap_address_t *local_if,
                                             const coap_address_t *server,
                                             coap_proto_t proto,
                                             void *app_data,
                                             coap_app_data_free_callback_t callback,
                                             coap_str_const_t *ws_host
                                            );

/**
 * Creates a new client session to the designated server, with PKI credentials
 * along with app_data information (as per coap_session_set_app_data2()) and
 * optional WebSockets host (as per coap_ws_set_host_request()) to remove timing
 *  window call-back in (D)TLS startup instead of doing
 *   coap_new_client_session_pki();
 *   coap_session_set_app_data2();
 * or
 *   coap_new_client_session_pki();
 *   coap_ws_set_host_request();
 *
 * Note: This function must be called in the locked state.
 *
 * @param ctx The CoAP context.
 * @param local_if Address of local interface. It is recommended to use NULL to
 *                 let the operating system choose a suitable local interface.
 *                 If an address is specified, the port number should be zero,
 *                 which means that a free port is automatically selected.
 * @param server The server's address. If the port number is zero, the default
 *               port for the protocol will be used.
 * @param proto CoAP Protocol.
 * @param setup_data PKI parameters.
 * @param app_data The pointer to the application data to store or NULL.
 * @param callback The optional release call-back for app_data on session
 *                 removal or NULL.
 * @param ws_host If proto is COAP_PROTO_WS or COAP_PROTO_WSS, then set the
 *                Host parameter accordingly.
 *
 * @return A new CoAP session or NULL if failed. Call coap_session_release_lkd()
 *         to free.
 */
coap_session_t *coap_new_client_session_pki3_lkd(coap_context_t *ctx,
                                                 const coap_address_t *local_if,
                                                 const coap_address_t *server,
                                                 coap_proto_t proto,
                                                 coap_dtls_pki_t *setup_data,
                                                 void *app_data,
                                                 coap_app_data_free_callback_t callback,
                                                 coap_str_const_t *ws_host
                                                );

/**
 * Creates a new client session to the designated server with PSK credentials
 *
 * Note: This function must be called in the locked state.
 *
 * @param ctx The CoAP context.
 * @param local_if Address of local interface. It is recommended to use NULL to let
 *                 the operating system choose a suitable local interface. If an
 *                 address is specified, the port number should be zero, which means
 *                 that a free port is automatically selected.
 * @param server The server's address. If the port number is zero, the default port
 *               for the protocol will be used.
 * @param proto Protocol.
 * @param identity PSK client identity
 * @param key PSK shared key
 * @param key_len PSK shared key length
 *
 * @return A new CoAP session or NULL if failed. Call coap_session_release_lkd to free.
 */
coap_session_t *coap_new_client_session_psk_lkd(coap_context_t *ctx,
                                                const coap_address_t *local_if,
                                                const coap_address_t *server,
                                                coap_proto_t proto,
                                                const char *identity,
                                                const uint8_t *key,
                                                unsigned key_len
                                               );

/**
 * Creates a new client session to the designated server, with PSK credentials
 * along with app_data information (as per coap_session_set_app_data2()) and
 * optional WebSockets host (as per coap_ws_set_host_request()) to remove timing
 *  window call-back in (D)TLS startup instead of doing
 *   coap_new_client_session_psk2();
 *   coap_session_set_app_data2();
 * or
 *   coap_new_client_session_psk2();
 *   coap_ws_set_host_request();
 *
 * Note: This function must be called in the locked state.
 *
 * @param ctx The CoAP context.
 * @param local_if Address of local interface. It is recommended to use NULL to
 *                 let the operating system choose a suitable local interface.
 *                 If an address is specified, the port number should be zero,
 *                 which means that a free port is automatically selected.
 * @param server The server's address. If the port number is zero, the default
 *               port for the protocol will be used.
 * @param proto CoAP Protocol.
 * @param setup_data PSK parameters.
 * @param app_data The pointer to the application data to store or NULL.
 * @param callback The optional release call-back for app_data on session
 *                 removal or NULL.
 * @param ws_host If proto is COAP_PROTO_WS or COAP_PROTO_WSS, then set the
 *                Host parameter accordingly.
 *
 * @return A new CoAP session or NULL if failed. Call coap_session_release_lkd()
 *         to free.
 */
coap_session_t *coap_new_client_session_psk3_lkd(coap_context_t *ctx,
                                                 const coap_address_t *local_if,
                                                 const coap_address_t *server,
                                                 coap_proto_t proto,
                                                 coap_dtls_cpsk_t *setup_data,
                                                 void *app_data,
                                                 coap_app_data_free_callback_t callback,
                                                 coap_str_const_t *ws_host
                                                );

/**
 * Close the current session (if not already closed) and reconnect to
 * server (client session only).
 *
 * @param session The session to reconnect.
 */
int coap_session_reconnect(coap_session_t *session);

/**
 * Create a new DTLS session for the @p session.
 * Note: the @p session is released if no DTLS server session can be created.
 *
 * @ingroup dtls_internal
 *
 * @param session   Session to add DTLS session to
 * @param now       The current time in ticks.
 *
 * @return CoAP session or @c NULL if error.
 */
coap_session_t *coap_session_new_dtls_session(coap_session_t *session,
                                              coap_tick_t now);

/**
 * Clear down a session following a keepalive failure.
 * The event handler will get notified of the failure.
 * Note: the @p session cannot be used after this function is called.
 *
 * @param session Session to clear down.
 *
 */
void coap_session_server_keepalive_failed(coap_session_t *session);

/**
 * Stores @p data with the given session, returning the previously stored
 * value or NULL. The data @p callback can be defined if the data is to be
 * released when the session is deleted.
 *
 * Note: This function must be called in the locked state.
 *
 * Note: It is the responsibility of the caller to free off (if appropriate) any
 * returned data.
 *
 * @param session The CoAP session.
 * @param data The pointer to the data to store or NULL to just clear out the
 *             previous data.
 * @param callback The optional release call-back for data on session
 *                 removal or NULL.
 *
 * @return The previous data (if any) stored in the session.
 */
void *coap_session_set_app_data2_lkd(coap_session_t *session, void *data,
                                     coap_app_data_free_callback_t callback);

/**
 * Stores @p data with the given endpoint, returning the previously stored
 * value or NULL. The data @p callback can be defined if the data is to be
 * released when the endpoint is deleted.
 *
 * Note: This function must be called in the locked state.
 *
 * Note: It is the responsibility of the caller to free off (if appropriate) any
 * returned data.
 *
 * @param endpoint The CoAP endpoint.
 * @param data The pointer to the data to store or NULL to just clear out the
 *             previous data.
 * @param callback The optional release call-back for data on endpoint
 *                 removal or NULL.
 *
 * @return The previous data (if any) stored in the endpoint.
 */
void *coap_endpoint_set_app_data_lkd(coap_endpoint_t *endpoint, void *data,
                                     coap_app_data_free_callback_t callback);

void coap_session_free(coap_session_t *session);
void coap_session_mfree(coap_session_t *session);

void coap_read_session(coap_context_t *ctx, coap_session_t *session, coap_tick_t now);

#if COAP_AF_NO_SOCKET_SUPPORT && !COAP_DISABLE_TCP
/**
 * Reads the bytes kept for each AF_NO_SOCKET stream session of @p ctx that
 * were passed to coap_no_socket_received() while the session was in use.
 *
 * Note: This function must be called in the locked state.
 *
 * @param ctx The CoAP context.
 *
 * @return @c 1 if a session still keeps bytes (it is still in use), else
 *         @c 0.
 */
int coap_no_socket_drain(coap_context_t *ctx);

/**
 * Called by the outermost coap_session_unhold_lkd() of an AF_NO_SOCKET
 * session that kept bytes while it was in use, to read them.
 *
 * Note: This function must be called in the locked state.
 *
 * @param session The session, still held.
 */
void coap_no_socket_unhold_read(coap_session_t *session);
#endif /* COAP_AF_NO_SOCKET_SUPPORT && !COAP_DISABLE_TCP */

void coap_connect_session(coap_session_t *session, coap_tick_t now);

void coap_handle_nack(coap_session_t *session,
                      coap_pdu_t *sent,
                      const coap_nack_reason_t reason,
                      const coap_mid_t mid);

/**
 * Session has failed due to a socket error.
 *
 * @param session The session that has failed.
 */
void coap_session_failed(coap_session_t *session);

/**
 * Session has been re-connected to server.
 *
 * @param session The session that has been re-established.
 */
void coap_session_reestablished(coap_session_t *session);

#define COAP_SESSION_REF(s) ((s)->ref

/* RFC7252 */
#define COAP_ACK_TIMEOUT(s) ((s)->ack_timeout)
#define COAP_ACK_RANDOM_FACTOR(s) ((s)->ack_random_factor)
#define COAP_MAX_RETRANSMIT(s) ((s)->max_retransmit)
#define COAP_NSTART(s) ((s)->nstart)
#define COAP_DEFAULT_LEISURE(s) ((s)->default_leisure)
#define COAP_PROBING_RATE(s) ((s)->probing_rate)
/* RFC9177 */
#define COAP_MAX_PAYLOADS(s) ((s)->max_payloads)
#define COAP_NON_MAX_RETRANSMIT(s) ((s)->non_max_retransmit)
#define COAP_NON_TIMEOUT(s) ((s)->non_timeout)
#define COAP_NON_TIMEOUT_TICKS(s) \
  (COAP_NON_TIMEOUT(s).integer_part * COAP_TICKS_PER_SECOND + \
   COAP_NON_TIMEOUT(s).fractional_part * COAP_TICKS_PER_SECOND / 1000)
#define COAP_NON_RECEIVE_TIMEOUT(s) ((s)->non_receive_timeout)
#define COAP_NON_PROBING_WAIT_BASE(s) ((s)->non_probing_wait_base)
#define COAP_NON_PARTIAL_TIMEOUT(s) ((s)->non_partial_timeout)

/**
 * The DEFAULT_LEISURE definition for the session (s).
 *
 * RFC 7252, Section 4.8
 * Initial value 5.0 seconds
 */
#define COAP_DEFAULT_LEISURE_TICKS(s) \
  (COAP_DEFAULT_LEISURE(s).integer_part * COAP_TICKS_PER_SECOND + \
   COAP_DEFAULT_LEISURE(s).fractional_part * COAP_TICKS_PER_SECOND / 1000)
/**
 * The MAX_TRANSMIT_SPAN definition for the session (s).
 *
 * RFC 7252, Section 4.8.2 Calculation of MAX_TRAMSMIT_SPAN
 *  ACK_TIMEOUT * ((2 ** (MAX_RETRANSMIT)) - 1) * ACK_RANDOM_FACTOR
 */
#define COAP_MAX_TRANSMIT_SPAN(s) \
  (((uint64_t)(s)->ack_timeout.integer_part * 1000 + (s)->ack_timeout.fractional_part) * \
   ((1 << ((s)->max_retransmit)) -1) * \
   ((uint64_t)(s)->ack_random_factor.integer_part * 1000 + \
    (s)->ack_random_factor.fractional_part) \
   / 1000000)

/**
 * The MAX_TRANSMIT_WAIT definition for the session (s).
 *
 * RFC 7252, Section 4.8.2 Calculation of MAX_TRAMSMIT_WAIT
 *  ACK_TIMEOUT * ((2 ** (MAX_RETRANSMIT + 1)) - 1) * ACK_RANDOM_FACTOR
 */
#define COAP_MAX_TRANSMIT_WAIT(s) \
  (((uint64_t)(s)->ack_timeout.integer_part * 1000 + (s)->ack_timeout.fractional_part) * \
   ((1 << ((s)->max_retransmit + 1)) -1) * \
   ((uint64_t)(s)->ack_random_factor.integer_part * 1000 + \
    (s)->ack_random_factor.fractional_part) \
   / 1000000)

#define COAP_MAX_TRANSMIT_WAIT_TICKS(s) \
  (COAP_MAX_TRANSMIT_WAIT(s) * COAP_TICKS_PER_SECOND)

/**
 * The PROCESSING_DELAY definition for the session (s).
 *
 * RFC 7252, Section 4.8.2 Calculation of PROCESSING_DELAY
 *  PROCESSING_DELAY set to ACK_TIMEOUT
 */
#define COAP_PROCESSING_DELAY(s) \
  (((s)->ack_timeout.integer_part * 1000 + (s)->ack_timeout.fractional_part + \
    500) / 1000)

/**
 * The MAX_RTT definition for the session (s).
 *
 * RFC 7252, Section 4.8.2 Calculation of MAX_RTT
 *  (2 * MAX_LATENCY) + PROCESSING_DELAY
 */
#define COAP_MAX_RTT(s) \
  ((2 * COAP_DEFAULT_MAX_LATENCY) + COAP_PROCESSING_DELAY(s))

/**
 * The EXCHANGE_LIFETIME definition for the session (s).
 *
 * RFC 7252, Section 4.8.2 Calculation of EXCHANGE_LIFETIME
 *  MAX_TRANSMIT_SPAN + (2 * MAX_LATENCY) + PROCESSING_DELAY
 */
#define COAP_EXCHANGE_LIFETIME(s) \
  (COAP_MAX_TRANSMIT_SPAN(s) + (2 * COAP_DEFAULT_MAX_LATENCY) + \
   COAP_PROCESSING_DELAY(s))

/**
 * The NON_LIFETIME definition for the session (s).
 *
 * RFC 7252, Section 4.8.2 Calculation of NON_LIFETIME
 *  MAX_TRANSMIT_SPAN + MAX_LATENCY
 */
#define COAP_NON_LIFETIME(s) \
  (COAP_MAX_TRANSMIT_SPAN(s) + COAP_DEFAULT_MAX_LATENCY)

/**
 * The NON_RECEIVE_TIMEOUT definition for the session (s).
 *
 * RFC9177 Section 6.2
 * 2 * NON_TIMEOUT
 */
#define COAP_NON_RECEIVE_TIMEOUT_TICKS(s) ( \
                                            COAP_NON_RECEIVE_TIMEOUT(s).integer_part * COAP_TICKS_PER_SECOND + \
                                            COAP_NON_RECEIVE_TIMEOUT(s).fractional_part * COAP_TICKS_PER_SECOND / 1000)

/**
 * The NON_PROBING_WAIT definition for the session (s).
 *
 * RFC9177 Section 6.2
 *  NON_PROBING_WAIT = NON_TIMEOUT * ((2 ** NON_MAX_RETRANSMIT) - 1) *
 *  ACK_RANDOM_FACTOR + (2 * MAX_LATENCY) + NON_TIMEOUT_RANDOM
 * Default is 247-248 seconds
 */
#define COAP_NON_PROBING_WAIT(s) \
  coap_add_fixed_fixed(COAP_NON_PROBING_WAIT_BASE(s), \
                       COAP_NON_TIMEOUT_RANDOM(s))

#define COAP_NON_PROBING_WAIT_TICKS(s) \
  (COAP_NON_PROBING_WAIT(s).integer_part * COAP_TICKS_PER_SECOND + \
   COAP_NON_PROBING_WAIT(s).fractional_part * COAP_TICKS_PER_SECOND / 1000)

/**
 * The NON_PARTIAL_TIMEOUT definition for the session (s).
 *
 * RFC9177 Section 6.2
 * Initial value EXCHANGE_LIFETIME (247 seconds)
 */
#define COAP_NON_PARTIAL_TIMEOUT_TICKS(s) \
  (COAP_NON_PARTIAL_TIMEOUT(s).integer_part * COAP_TICKS_PER_SECOND + \
   COAP_NON_PARTIAL_TIMEOUT(s).fractional_part * COAP_TICKS_PER_SECOND / 1000)

/**
 * The NON_TIMEOUT_RANDOM definition for the session (s).
 *
 * RFC9177 Section 6.2
 * Default is 2-3 seconds
 */
#define COAP_NON_TIMEOUT_RANDOM(s) \
  coap_get_non_timeout_random(s)

#if COAP_CLIENT_SUPPORT
#define COAP_FIRST_TIMEOUT_TICKS(s) \
  ((coap_tick_t)(s)->context->first_timeout * COAP_TICKS_PER_SECOND)

#define COAP_FIRST_TIMEOUT_MSECS(s) \
  ((uint32_t)(s)->context->first_timeout * 1000U)
#endif /* COAP_CLIENT_SUPPORT */

/** @} */

#define SESSIONS_ADD(e, obj) \
  HASH_ADD(hh, (e), addr_hash, sizeof((obj)->addr_hash), (obj))

#define SESSIONS_DELETE(e, obj) \
  HASH_DELETE(hh, (e), (obj))

#define SESSIONS_ITER(e, el, rtmp)  \
  HASH_ITER(hh, (e), el, rtmp)

/**
 * Determine what is the next session that is to be used for the next iteration.
 *
 * Check @p session_curr is still a valid session (using @p hash_addr) lookup)
 * If so, use session_cur->hh.next (as @p session_next may not be valid)
 * If not, check @p session_next is a valid session
 * If so, use @p session_next
 * If not, then use @p session_head.
 * Update @p session_next with the future next session, or NULL.
 *
 * @param session_head The first session entry in the the (hashed) linked list.
 * @param session_curr The session entry just processed.
 * @param session_next The next session as determined at the start of the loop
 *                     just processed (updated).
 * @param addr_hash    The hash value of @p session_curr at the start of the
 *                     loop just processed (updated).
 *
 * @return Next session to use, else NULL.
 */
coap_session_t *coap_get_next_session_ep(coap_session_t *session_head,
                                         coap_session_t *session_curr,
                                         coap_session_t **session_next,
                                         coap_addr_hash_t *addr_hash);

/**
 * Determine what is the next session that is to be used for the next iteration.
 *
 * Check @p session_curr is still a valid session
 * If so, use session_cur->hh.next (as @p session_next may not be valid)
 * If not, check @p session_next is a valid session
 * If so, use @p session_next
 * If not, then use @p session_head.
 * Update @p session_next with the future next session, or NULL.
 *
 * @param session_head The first session entry in the the (hashed) linked list.
 * @param session_curr The session entry just processed.
 * @param session_next The next session as determined at the start of the loop
 *                     just processed (updated).
 *
 * @return Next session to use, else NULL.
 */
coap_session_t *coap_get_next_session_cl(coap_session_t *session_head,
                                         coap_session_t *session_curr,
                                         coap_session_t **session_next);

#define SESSIONS_ITER_EP_SAFE(e, el, rtmp, hhtmp)                                   \
  for ((el) = (e), (el) ? memcpy(&(hhtmp), &(el)->addr_hash, sizeof(hhtmp)) : NULL, \
       (rtmp) = (el) ? (el)->hh.next : NULL;                                        \
       (el);                                                                        \
       (el) = coap_get_next_session_ep((e), (el), &(rtmp), &(hhtmp)))

#define SESSIONS_ITER_CL_SAFE(e, el, rtmp)   \
  for ((el) = (e),                           \
       (rtmp) = (el) ? (el)->hh.next : NULL; \
       (el);                                 \
       (el) = coap_get_next_session_cl((e), (el), &(rtmp)))

#define SESSIONS_FIND(e, k, res) {              \
    HASH_FIND(hh, (e), &(k), sizeof(k), (res)); \
  }

#define SESSIONS_FIND_HP(e, k, res) {           \
    HASH_FIND(hh, (e), (k), sizeof(*k), (res)); \
  }

#ifdef __cplusplus
}
#endif

#endif /* COAP_SESSION_INTERNAL_H_ */
