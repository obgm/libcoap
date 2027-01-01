/* libcoap unit tests
 *
 * Copyright (C) 2026-2027 John Roy
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see
 * README for terms of use.
 */

#include "test_common.h"
#include "test_no_socket.h"

#if COAP_AF_NO_SOCKET_SUPPORT && COAP_CLIENT_SUPPORT && COAP_SERVER_SUPPORT
#include <stdio.h>
#include <string.h>

/*
 * The tests join a client session and a server endpoint, each in its own
 * context, by in-memory links: what the client writes is held in t_c2s, and
 * what the server writes in t_s2c, until the test hands it to the other side
 * with coap_no_socket_received().
 *
 * The addresses are as each side sees them: the client's session is to
 * T_SERVER_ID, and the server's endpoint listens on T_LISTEN_ID and sees the
 * client as T_CLIENT_ID.
 */

static char t_ids[4];
#define T_SERVER_ID ((coap_ns_link_t)&t_ids[0])
#define T_LISTEN_ID ((coap_ns_link_t)&t_ids[1])
#define T_CLIENT_ID ((coap_ns_link_t)&t_ids[2])
#define T_OTHER_ID ((coap_ns_link_t)&t_ids[3])

#define T_UNLIMITED ((size_t)-1)
#define T_MAX_DGRMS 8

typedef struct t_link_t {
  uint8_t buf[8192];
  size_t len;           /* bytes written and not yet delivered */
  size_t dgrm_len[T_MAX_DGRMS]; /* datagram lengths, for UDP */
  unsigned num_dgrms;
  size_t credit;        /* bytes the writer may still write */
  int fail;             /* the write handler returns -1 */
  unsigned closes;      /* calls of the close handler */
} t_link_t;

static t_link_t t_c2s;  /* written by the client */
static t_link_t t_s2c;  /* written by the server */
static coap_context_t *t_cctx;
static coap_context_t *t_sctx;
static coap_endpoint_t *t_ep;
static coap_session_t *t_client;
/* The client's link: to T_SERVER_ID, with a NULL local ns_link */
static coap_addr_tuple_t t_client_link;
/* The server's link: from T_CLIENT_ID, to the endpoint on T_LISTEN_ID */
static coap_addr_tuple_t t_server_link;

static int t_connect_ret;
static unsigned t_connects;
static size_t t_open_c2s_credit = T_UNLIMITED; /* client's credit at t_open() */

static unsigned t_responses;
static coap_pdu_code_t t_resp_code;
static char t_resp_body[64];

#define T_MAX_EVENTS 32
static coap_event_t t_events[T_MAX_EVENTS];
static unsigned t_num_events;

static t_link_t *
t_link_of(coap_session_t *session) {
  return coap_session_get_context(session) == t_cctx ? &t_c2s : &t_s2c;
}

/* Each handler is given the ns_link of the session's remote address */
static void
t_check_ns_link(coap_session_t *session, coap_ns_link_t ns_link) {
  CU_ASSERT(ns_link == (coap_session_get_context(session) == t_cctx ?
                        T_SERVER_ID : T_CLIENT_ID));
  CU_ASSERT(coap_address_get_no_socket_id(coap_session_get_addr_remote(session)) ==
            ns_link);
}

static coap_ns_link_t t_create_ret;
static unsigned t_creates;
static coap_uri_scheme_t t_create_scheme;
static coap_resolve_type_t t_create_type;

static coap_ns_link_t
t_create(coap_uri_scheme_t scheme, coap_resolve_type_t type) {
  t_creates++;
  t_create_scheme = scheme;
  t_create_type = type;
  return t_create_ret;
}

static int
t_connect(coap_session_t *session, coap_ns_link_t ns_link) {
  CU_ASSERT(coap_session_get_context(session) == t_cctx);
  t_check_ns_link(session, ns_link);
  t_connects++;
  return t_connect_ret;
}

static ssize_t
t_write(coap_session_t *session, coap_ns_link_t ns_link, const uint8_t *data,
        size_t datalen) {
  t_link_t *link = t_link_of(session);
  size_t n = datalen;

  t_check_ns_link(session, ns_link);
  if (link->fail)
    return -1;
  if (COAP_PROTO_NOT_RELIABLE(coap_session_get_proto(session))) {
    /* A datagram goes whole or not at all */
    if (link->num_dgrms == T_MAX_DGRMS || datalen > link->credit ||
        datalen > sizeof(link->buf) - link->len)
      return 0;
    link->dgrm_len[link->num_dgrms++] = datalen;
  }
  if (n > link->credit)
    n = link->credit;
  if (n > sizeof(link->buf) - link->len)
    n = sizeof(link->buf) - link->len;
  memcpy(link->buf + link->len, data, n);
  link->len += n;
  if (link->credit != T_UNLIMITED)
    link->credit -= n;
  return (ssize_t)n;
}

static void
t_close(coap_session_t *session, coap_ns_link_t ns_link) {
  t_check_ns_link(session, ns_link);
  t_link_of(session)->closes++;
  return;
}

static const coap_no_socket_ops_t t_ops = { t_create, t_connect, NULL, t_write, t_close, NULL };

#if !COAP_DISABLE_TCP
/* Hands what the client wrote to the server, chunk bytes per call */
static int
t_to_server(size_t chunk) {
  uint8_t data[sizeof(t_c2s.buf)];
  size_t len = t_c2s.len;
  size_t offset = 0;
  int ok = 1;

  memcpy(data, t_c2s.buf, len);
  t_c2s.len = 0;
  while (offset < len && ok) {
    size_t n = len - offset < chunk ? len - offset : chunk;

    ok = coap_no_socket_received(t_sctx, &t_server_link,
                                 data + offset, n);
    offset += n;
  }
  return ok;
}

/* Hands what the server wrote to the client, chunk bytes per call */
static int
t_to_client(size_t chunk) {
  uint8_t data[sizeof(t_s2c.buf)];
  size_t len = t_s2c.len;
  size_t offset = 0;
  int ok = 1;

  memcpy(data, t_s2c.buf, len);
  t_s2c.len = 0;
  while (offset < len && ok) {
    size_t n = len - offset < chunk ? len - offset : chunk;

    ok = coap_no_socket_received(t_cctx, &t_client_link,
                                 data + offset, n);
    offset += n;
  }
  return ok;
}
#endif /* !COAP_DISABLE_TCP */

/* Hands each datagram the client wrote to the server */
static int
t_dgrms_to_server(void) {
  size_t offset = 0;
  unsigned i;
  int ok = 1;

  for (i = 0; i < t_c2s.num_dgrms; i++) {
    ok &= coap_no_socket_received(t_sctx, &t_server_link,
                                  t_c2s.buf + offset, t_c2s.dgrm_len[i]);
    offset += t_c2s.dgrm_len[i];
  }
  t_c2s.len = 0;
  t_c2s.num_dgrms = 0;
  return ok;
}

/* Hands each datagram the server wrote to the client */
static int
t_dgrms_to_client(void) {
  size_t offset = 0;
  unsigned i;
  int ok = 1;

  for (i = 0; i < t_s2c.num_dgrms; i++) {
    ok &= coap_no_socket_received(t_cctx, &t_client_link,
                                  t_s2c.buf + offset, t_s2c.dgrm_len[i]);
    offset += t_s2c.dgrm_len[i];
  }
  t_s2c.len = 0;
  t_s2c.num_dgrms = 0;
  return ok;
}

static int
t_event_handler(coap_session_t *session COAP_UNUSED,
                const coap_event_t event) {
  if (t_num_events < T_MAX_EVENTS)
    t_events[t_num_events++] = event;
  return 0;
}

#if !COAP_DISABLE_TCP
static int
t_event_seen(coap_event_t event) {
  unsigned i;

  for (i = 0; i < t_num_events; i++) {
    if (t_events[i] == event)
      return 1;
  }
  return 0;
}
#endif /* !COAP_DISABLE_TCP */

static coap_response_t
t_response_handler(coap_session_t *session COAP_UNUSED,
                   const coap_pdu_t *sent COAP_UNUSED,
                   const coap_pdu_t *received,
                   const coap_mid_t mid COAP_UNUSED) {
  size_t len;
  const uint8_t *data;

  t_responses++;
  t_resp_code = coap_pdu_get_code(received);
  t_resp_body[0] = '\000';
  if (coap_get_data(received, &len, &data) && len < sizeof(t_resp_body)) {
    memcpy(t_resp_body, data, len);
    t_resp_body[len] = '\000';
  }
  return COAP_RESPONSE_OK;
}

static void
t_hnd_get(coap_resource_t *resource COAP_UNUSED,
          coap_session_t *session COAP_UNUSED,
          const coap_pdu_t *request COAP_UNUSED,
          const coap_string_t *query COAP_UNUSED,
          coap_pdu_t *response) {
  static const char body[] = "hello, no socket";

  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
  coap_add_data(response, sizeof(body) - 1, (const uint8_t *)body);
}

/* Bytes the /reenter handler passes to the server while in use */
static uint8_t t_reenter_data[64];
static size_t t_reenter_len;
static int t_reenter_ok;

static void
t_hnd_get_reenter(coap_resource_t *resource,
                  coap_session_t *session,
                  const coap_pdu_t *request,
                  const coap_string_t *query,
                  coap_pdu_t *response) {
  if (t_reenter_len) {
    size_t len = t_reenter_len;

    t_reenter_len = 0;
    t_reenter_ok = coap_no_socket_received(t_sctx, &t_server_link,
                                           t_reenter_data, len);
  }
  t_hnd_get(resource, session, request, query, response);
}

/*
 * Creates the two contexts, a server endpoint for proto with two resources,
 * and a client session for proto (which writes its CSM, for a reliable
 * protocol, unless t_connect_ret is 0 or the client's credit is 0).
 */
static int
t_open(coap_proto_t proto) {
  coap_resource_t *r;

  memset(&t_c2s, 0, sizeof(t_c2s));
  memset(&t_s2c, 0, sizeof(t_s2c));
  t_c2s.credit = t_open_c2s_credit;
  t_s2c.credit = T_UNLIMITED;
  t_connects = 0;
  t_responses = 0;
  t_resp_code = 0;
  t_resp_body[0] = '\000';
  t_num_events = 0;
  coap_address_set_no_socket(&t_client_link.remote, T_SERVER_ID);
  coap_address_set_no_socket(&t_client_link.local, NULL);
  coap_address_set_no_socket(&t_server_link.remote, T_CLIENT_ID);
  coap_address_set_no_socket(&t_server_link.local, T_LISTEN_ID);

  t_sctx = coap_new_context(NULL);
  t_cctx = coap_new_context(NULL);
  CU_ASSERT_PTR_NOT_NULL(t_sctx);
  CU_ASSERT_PTR_NOT_NULL(t_cctx);
  if (!t_sctx || !t_cctx)
    return 0;
  CU_ASSERT(coap_set_no_socket_ops(&t_ops));
  coap_register_event_handler(t_sctx, t_event_handler);
  coap_register_event_handler(t_cctx, t_event_handler);
  coap_register_response_handler(t_cctx, t_response_handler);

  r = coap_resource_init(coap_make_str_const("test"), 0);
  coap_register_request_handler(r, COAP_REQUEST_GET, t_hnd_get);
  coap_add_resource(t_sctx, r);
  r = coap_resource_init(coap_make_str_const("reenter"), 0);
  coap_register_request_handler(r, COAP_REQUEST_GET, t_hnd_get_reenter);
  coap_add_resource(t_sctx, r);

  t_ep = coap_new_endpoint(t_sctx, &t_server_link.local, proto);
  CU_ASSERT_PTR_NOT_NULL(t_ep);
  t_client = coap_new_client_session3(t_cctx, NULL, &t_client_link.remote, proto,
                                      NULL, NULL,
                                      proto == COAP_PROTO_WS ?
                                      coap_make_str_const("example.org") : NULL);
  return t_ep && t_client;
}

static void
t_close_all(void) {
  if (t_client)
    coap_session_release(t_client);
  t_client = NULL;
  coap_free_context(t_cctx);
  coap_free_context(t_sctx);
  t_cctx = NULL;
  t_sctx = NULL;
  t_ep = NULL;
  t_connect_ret = 1;
  t_open_c2s_credit = T_UNLIMITED;
}

#if !COAP_DISABLE_TCP
/* Exchanges the CSMs, the client's in one call */
static int
t_open_tcp(void) {
  if (!t_open(COAP_PROTO_TCP))
    return 0;
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  return coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED;
}
#endif /* !COAP_DISABLE_TCP */

static coap_session_t *
t_server_session(void) {
  return coap_session_get_by_peer(t_sctx, &t_server_link.remote, 0);
}

/* Sends GET /path from the client */
static coap_mid_t
t_get(const char *path) {
  coap_pdu_t *pdu;

  pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                      coap_new_message_id(t_client),
                      coap_session_max_pdu_size(t_client));
  CU_ASSERT_PTR_NOT_NULL_FATAL(pdu);
  coap_add_option(pdu, COAP_OPTION_URI_PATH, strlen(path),
                  (const uint8_t *)path);
  return coap_send(t_client, pdu);
}

#if !COAP_DISABLE_TCP
/* The CSMs cross, and both sides are established */
static void
t_no_socket_csm_exchange(void) {
  coap_session_t *server;

  t_connect_ret = 1;
  CU_ASSERT_FATAL(t_open(COAP_PROTO_TCP));
  CU_ASSERT_EQUAL(t_connects, 1);
  /* The client's CSM is written; the server has no session yet */
  CU_ASSERT(t_c2s.len > 0);
  CU_ASSERT_PTR_NULL(t_server_session());
  CU_ASSERT(coap_is_af_no_socket(coap_session_get_addr_remote(t_client)));

  /* The client's first bytes make the server session, which sends its CSM */
  CU_ASSERT(t_to_server(T_UNLIMITED));
  server = t_server_session();
  CU_ASSERT_PTR_NOT_NULL_FATAL(server);
  CU_ASSERT(coap_session_get_proto(server) == COAP_PROTO_TCP);
  CU_ASSERT(coap_session_get_type(server) == COAP_SESSION_TYPE_SERVER);
  CU_ASSERT(coap_session_get_state(server) == COAP_SESSION_STATE_ESTABLISHED);
  CU_ASSERT(coap_address_get_no_socket_id(coap_session_get_addr_local(server)) ==
            T_LISTEN_ID);
  CU_ASSERT(t_s2c.len > 0);
  CU_ASSERT(t_event_seen(COAP_EVENT_SERVER_SESSION_NEW));

  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED);
  CU_ASSERT(t_event_seen(COAP_EVENT_TCP_CONNECTED));
  CU_ASSERT(t_event_seen(COAP_EVENT_SESSION_CONNECTED));
  t_close_all();
}

/* A server session made before any bytes, by a zero length call */
static void
t_no_socket_accept_empty(void) {
  CU_ASSERT_FATAL(t_open(COAP_PROTO_TCP));
  CU_ASSERT(coap_no_socket_received(t_sctx, &t_server_link,
                                    NULL, 0));
  CU_ASSERT_PTR_NOT_NULL(t_server_session());
  CU_ASSERT(t_s2c.len > 0);
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED);
  t_close_all();
}

/* A request one byte per call, the response three bytes per call */
static void
t_no_socket_request_split(void) {
  CU_ASSERT_FATAL(t_open_tcp());
  t_get("test");
  CU_ASSERT(t_c2s.len > 0);
  CU_ASSERT(t_to_server(1));
  CU_ASSERT(t_s2c.len > 0);
  CU_ASSERT(t_to_client(3));
  CU_ASSERT_EQUAL(t_responses, 1);
  CU_ASSERT_EQUAL(t_resp_code, COAP_RESPONSE_CODE_CONTENT);
  CU_ASSERT_STRING_EQUAL(t_resp_body, "hello, no socket");

  /* Two requests in one call */
  t_get("test");
  t_get("test");
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 3);
  t_close_all();
}

/*
 * The server's write takes nothing, then 3 bytes, then the rest, each on
 * coap_no_socket_writable(); a second response waits behind the first.
 */
static void
t_no_socket_write_blocked(void) {
  CU_ASSERT_FATAL(t_open_tcp());
  t_s2c.credit = 0;
  t_get("test");
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_s2c.len, 0);
  t_get("test");
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_s2c.len, 0);

  /* Not yet writable: nothing more */
  coap_io_process(t_sctx, COAP_IO_NO_WAIT);
  CU_ASSERT_EQUAL(t_s2c.len, 0);

  t_s2c.credit = 3;
  coap_no_socket_writable(t_sctx, &t_server_link);
  CU_ASSERT_EQUAL(t_s2c.len, 3);
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 0);

  t_s2c.credit = T_UNLIMITED;
  coap_no_socket_writable(t_sctx, &t_server_link);
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 2);
  CU_ASSERT_STRING_EQUAL(t_resp_body, "hello, no socket");
  t_close_all();
}

/*
 * The client's CSM write takes nothing when the session is made, then the
 * rest on coap_no_socket_writable(), with a request queued behind it.
 */
static void
t_no_socket_csm_write_blocked(void) {
  t_open_c2s_credit = 0;
  CU_ASSERT_FATAL(t_open(COAP_PROTO_TCP));
  CU_ASSERT_EQUAL(t_c2s.len, 0);
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_CSM);
  t_get("test");
  CU_ASSERT_EQUAL(t_c2s.len, 0);

  t_c2s.credit = 2;
  coap_no_socket_writable(t_cctx, &t_client_link);
  CU_ASSERT_EQUAL(t_c2s.len, 2);
  t_c2s.credit = T_UNLIMITED;
  coap_no_socket_writable(t_cctx, &t_client_link);
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED);
  /* The request went once the CSM was established */
  coap_io_process(t_cctx, COAP_IO_NO_WAIT);
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 1);
  t_close_all();
}

/* A connect handler that returns 0 is completed by writable */
static void
t_no_socket_connect_later(void) {
  t_connect_ret = 0;
  CU_ASSERT_FATAL(t_open(COAP_PROTO_TCP));
  CU_ASSERT_EQUAL(t_connects, 1);
  CU_ASSERT_EQUAL(t_c2s.len, 0);
  CU_ASSERT(!t_event_seen(COAP_EVENT_TCP_CONNECTED));
  /* Nothing is read until the link is open */
  CU_ASSERT(!coap_no_socket_received(t_cctx, &t_client_link,
                                     (const uint8_t *)"x", 1));

  coap_no_socket_writable(t_cctx, &t_client_link);
  CU_ASSERT(t_event_seen(COAP_EVENT_TCP_CONNECTED));
  CU_ASSERT(t_c2s.len > 0);
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED);
  t_close_all();

  /* A connect handler that fails: no session */
  t_connect_ret = -1;
  CU_ASSERT(t_open(COAP_PROTO_TCP) == 0);
  CU_ASSERT_PTR_NULL(t_client);
  t_close_all();
}

/* The client's application closes its link, then the server's does */
static void
t_no_socket_closed_by_app(void) {
  coap_session_t *server;

  CU_ASSERT_FATAL(t_open_tcp());
  coap_no_socket_closed(t_cctx, &t_client_link);
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_NONE);
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT(t_event_seen(COAP_EVENT_TCP_CLOSED));
  /* Nothing more is taken, and a second close does nothing */
  CU_ASSERT(!coap_no_socket_received(t_cctx, &t_client_link,
                                     (const uint8_t *)"x", 1));
  coap_no_socket_closed(t_cctx, &t_client_link);
  CU_ASSERT_EQUAL(t_c2s.closes, 1);

  server = t_server_session();
  CU_ASSERT_PTR_NOT_NULL_FATAL(server);
  coap_no_socket_closed(t_sctx, &t_server_link);
  CU_ASSERT(coap_session_get_state(server) == COAP_SESSION_STATE_NONE);
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
  /* The closed server session is freed as an accepted TCP one is */
  coap_io_process(t_sctx, COAP_IO_NO_WAIT);
  CU_ASSERT_PTR_NULL(t_server_session());

  /* A new link from the same peer is a new session */
  CU_ASSERT(coap_no_socket_received(t_sctx, &t_server_link,
                                    NULL, 0));
  CU_ASSERT_PTR_NOT_NULL(t_server_session());
  t_close_all();
  CU_ASSERT_EQUAL(t_s2c.closes, 2);
}

/* libcoap closes the links: the client's release, the server's context */
static void
t_no_socket_closed_by_libcoap(void) {
  CU_ASSERT_FATAL(t_open_tcp());
  coap_session_release(t_client);
  t_client = NULL;
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT_EQUAL(t_s2c.closes, 0);
  coap_free_context(t_sctx);
  t_sctx = NULL;
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
  t_close_all();
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
}

/* A write that fails closes the link as a socket reset does */
static void
t_no_socket_write_fails(void) {
  CU_ASSERT_FATAL(t_open_tcp());
  t_c2s.fail = 1;
  CU_ASSERT(t_get("test") == COAP_INVALID_MID);
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_NONE);
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  t_close_all();
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
}

/*
 * Bytes passed while the server session is in use (from its own request
 * handler) are kept, and read in order once the handler is done.
 */
static void
t_no_socket_received_while_in_use(void) {
  CU_ASSERT_FATAL(t_open_tcp());
  /* The bytes of a GET /test, passed from the handler of GET /reenter */
  t_get("test");
  CU_ASSERT(t_c2s.len <= sizeof(t_reenter_data));
  memcpy(t_reenter_data, t_c2s.buf, t_c2s.len);
  t_reenter_len = t_c2s.len;
  t_c2s.len = 0;
  t_reenter_ok = 0;

  t_get("reenter");
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_reenter_len, 0);
  CU_ASSERT(t_reenter_ok);
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 2);
  t_close_all();
}

/* An AF_NO_SOCKET session is not waited on as a socket */
static void
t_no_socket_no_fd(void) {
  coap_fd_t read_fds[8];
  coap_fd_t write_fds[8];
  unsigned int have_read = 0;
  unsigned int have_write = 0;
  unsigned int rem_timeout_ms;
  unsigned int i;

  CU_ASSERT_FATAL(t_open_tcp());
  t_s2c.credit = 0;
  t_get("test");
  CU_ASSERT(t_to_server(T_UNLIMITED));
  /* The server session now waits to write */
  CU_ASSERT(coap_io_get_fds(t_sctx, read_fds, &have_read, 8, write_fds,
                            &have_write, 8, &rem_timeout_ms));
  for (i = 0; i < have_read; i++)
    CU_ASSERT(read_fds[i] != COAP_INVALID_SOCKET);
  for (i = 0; i < have_write; i++)
    CU_ASSERT(write_fds[i] != COAP_INVALID_SOCKET);
  t_close_all();
}
#endif /* !COAP_DISABLE_TCP */

/* Which session or endpoint the local address of a link selects */
static void
t_no_socket_local(void) {
  coap_addr_tuple_t link;
  coap_address_t local;
  coap_endpoint_t *ep;
  coap_session_t *session;
  static const uint8_t ping[] = { 0x40, 0x00, 0x12, 0x34 }; /* CoAP ping */

  CU_ASSERT_FATAL(t_open(COAP_PROTO_UDP));

  /* An endpoint is found by its listen address alone, which may be NULL */
  link = t_server_link;
  coap_address_set_no_socket(&link.local, NULL);
  CU_ASSERT(!coap_no_socket_received(t_sctx, &link, ping, sizeof(ping)));
  ep = coap_new_endpoint(t_sctx, &link.local, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL_FATAL(ep);
  CU_ASSERT(coap_no_socket_received(t_sctx, &link, ping, sizeof(ping)));
  session = t_server_session();
  CU_ASSERT_PTR_NOT_NULL_FATAL(session);
  CU_ASSERT_PTR_NULL(coap_address_get_no_socket_id(coap_session_get_addr_local(session)));

  /* A client session with a local address: found by it, or by a NULL ns_link */
  coap_session_release(t_client);
  coap_address_set_no_socket(&local, T_LISTEN_ID);
  t_client = coap_new_client_session3(t_cctx, &local, &t_client_link.remote,
                                      COAP_PROTO_UDP, NULL, NULL, NULL);
  CU_ASSERT_PTR_NOT_NULL_FATAL(t_client);
  link = t_client_link;
  CU_ASSERT(coap_no_socket_received(t_cctx, &link, ping, sizeof(ping)));
  link.local = local;
  CU_ASSERT(coap_no_socket_received(t_cctx, &link, ping, sizeof(ping)));
  coap_address_set_no_socket(&link.local, T_OTHER_ID);
  CU_ASSERT(!coap_no_socket_received(t_cctx, &link, ping, sizeof(ping)));
  /* Not an AF_NO_SOCKET local address */
  coap_address_init(&link.local);
  CU_ASSERT(!coap_no_socket_received(t_cctx, &link, ping, sizeof(ping)));
  t_close_all();
}

/* UDP: a request and its response, a datagram per message */
static void
t_no_socket_udp(void) {
  coap_session_t *server;

  CU_ASSERT_FATAL(t_open(COAP_PROTO_UDP));
  CU_ASSERT_EQUAL(t_connects, 1);
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED);
  t_get("test");
  CU_ASSERT_EQUAL(t_c2s.num_dgrms, 1);
  CU_ASSERT(t_dgrms_to_server());
  server = t_server_session();
  CU_ASSERT_PTR_NOT_NULL(server);
  CU_ASSERT_EQUAL(t_s2c.num_dgrms, 1);
  CU_ASSERT(t_dgrms_to_client());
  CU_ASSERT_EQUAL(t_responses, 1);
  CU_ASSERT_STRING_EQUAL(t_resp_body, "hello, no socket");

  /* A write that takes nothing: the CON request is sent again later */
  t_c2s.credit = 0;
  t_get("test");
  CU_ASSERT_EQUAL(t_c2s.len, 0);
  t_close_all();
  /* The client's link is closed; the server's sessions share its endpoint */
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT_EQUAL(t_s2c.closes, 0);
}

#if COAP_WS_SUPPORT
/* WebSockets over the application's stream: handshake, then a request */
static void
t_no_socket_ws(void) {
  int i;

  CU_ASSERT_FATAL(t_open(COAP_PROTO_WS));
  /* The client's HTTP upgrade request */
  CU_ASSERT(t_c2s.len > 0);
  CU_ASSERT(memcmp(t_c2s.buf, "GET ", 4) == 0);
  for (i = 0; i < 4; i++) {
    CU_ASSERT(t_to_server(7));
    CU_ASSERT(t_to_client(5));
  }
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_ESTABLISHED);
  t_get("test");
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 1);
  CU_ASSERT_STRING_EQUAL(t_resp_body, "hello, no socket");
  /* Both links gone, so no WebSockets close handshake to wait for */
  coap_no_socket_closed(t_cctx, &t_client_link);
  coap_no_socket_closed(t_sctx, &t_server_link);
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
  t_close_all();
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
}
#endif /* COAP_WS_SUPPORT */

static coap_addr_info_t *
t_resolve(const char *host, int scheme_hint_bits) {
  coap_str_const_t address;

  address.s = (const uint8_t *)host;
  address.length = strlen(host);
  return coap_resolve_address_info(&address, 0, 0, 0, 0, 0,
                                   scheme_hint_bits, COAP_RESOLVE_TYPE_REMOTE);
}

/* The host %no_sockets: only that, and not a part of it or a longer one */
static void
t_no_socket_host(void) {
  static const char *const others[] = {
    "", "%", "%no", "%no_socket", "%no_socketsx", "%2Fno_sockets", "no_sockets",
    "%NO_SOCKETS", "127.0.0.1"
  };
  static const char uri_str[] = "coap://%no_sockets/test";
  static const coap_no_socket_ops_t no_create = {
    NULL, t_connect, NULL, t_write, t_close, NULL
  };
  coap_str_const_t host;
  coap_addr_info_t *info;
  coap_optlist_t *optlist = NULL;
  coap_uri_t uri;
  size_t i;

  for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
    host.s = (const uint8_t *)others[i];
    host.length = strlen(others[i]);
    CU_ASSERT(!coap_host_is_no_socket(&host));
  }
  host.s = NULL;
  host.length = 0;
  CU_ASSERT(!coap_host_is_no_socket(&host));
  CU_ASSERT(!coap_host_is_no_socket(NULL));

  /* As in a URI, whose host is not terminated */
  CU_ASSERT_FATAL(coap_split_uri((const uint8_t *)uri_str, strlen(uri_str),
                                 &uri) == 0);
  CU_ASSERT(coap_host_is_no_socket(&uri.host));

  /* The create handler gives the ns_link */
  CU_ASSERT(coap_set_no_socket_ops(&t_ops));
  t_creates = 0;
  t_create_ret = T_SERVER_ID;
  info = t_resolve("%no_sockets", COAP_URI_SCHEME_COAP_BIT);
  CU_ASSERT_PTR_NOT_NULL_FATAL(info);
  CU_ASSERT_PTR_NULL(info->next);
  CU_ASSERT(info->proto == COAP_PROTO_UDP);
  CU_ASSERT(info->scheme == COAP_URI_SCHEME_COAP);
  CU_ASSERT(coap_is_af_no_socket(&info->addr));
  CU_ASSERT(coap_address_get_no_socket_id(&info->addr) == T_SERVER_ID);
  CU_ASSERT_EQUAL(t_creates, 1);
  CU_ASSERT(t_create_scheme == COAP_URI_SCHEME_COAP);
  CU_ASSERT(t_create_type == COAP_RESOLVE_TYPE_REMOTE);

  /* %no_sockets is not sent as Uri-Host */
  CU_ASSERT(coap_uri_into_optlist(&uri, &info->addr, &optlist, 1));
  CU_ASSERT_PTR_NOT_NULL_FATAL(optlist);
  CU_ASSERT_EQUAL(optlist->number, COAP_OPTION_URI_PATH);
  CU_ASSERT_PTR_NULL(optlist->next);
  coap_delete_optlist(optlist);
  coap_free_address_info(info);

  /* Another host does not ask for one */
  coap_free_address_info(t_resolve("127.0.0.1", COAP_URI_SCHEME_COAP_BIT));
  coap_free_address_info(t_resolve("", COAP_URI_SCHEME_COAP_BIT));
  CU_ASSERT_EQUAL(t_creates, 1);

  /* No scheme, the create handler fails, or there is none */
  CU_ASSERT_PTR_NULL(t_resolve("%no_sockets", 0));
  t_create_ret = NULL;
  CU_ASSERT_PTR_NULL(t_resolve("%no_sockets", COAP_URI_SCHEME_COAP_BIT));
  CU_ASSERT_EQUAL(t_creates, 2);
  CU_ASSERT(coap_set_no_socket_ops(&no_create));
  CU_ASSERT_PTR_NULL(t_resolve("%no_sockets", COAP_URI_SCHEME_COAP_BIT));
  CU_ASSERT_EQUAL(t_creates, 2);
}

/* The listen handler: given the endpoint's link, and can refuse */
static int t_listen_ret;
static unsigned t_listens;

static int
t_listen(coap_endpoint_t *endpoint, coap_ns_link_t ns_link) {
  CU_ASSERT(coap_endpoint_get_context(endpoint) == t_sctx);
  CU_ASSERT(ns_link == T_LISTEN_ID);
  t_listens++;
  return t_listen_ret;
}

static void
t_no_socket_listen(void) {
  static const coap_no_socket_ops_t ops = {
    NULL, NULL, t_listen, t_write, t_close, NULL
  };
  static const coap_proto_t protos[] = {
    COAP_PROTO_UDP,
#if !COAP_DISABLE_TCP
    COAP_PROTO_TCP,
#endif /* !COAP_DISABLE_TCP */
  };
  coap_address_t addr;
  size_t i;

  CU_ASSERT_PTR_NULL(coap_endpoint_get_context(NULL));
  coap_address_set_no_socket(&addr, T_LISTEN_ID);
  CU_ASSERT(coap_set_no_socket_ops(&ops));
  for (i = 0; i < sizeof(protos) / sizeof(protos[0]); i++) {
    t_sctx = coap_new_context(NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(t_sctx);
    t_listens = 0;
    t_listen_ret = 1;
    CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(t_sctx, &addr, protos[i]));
    t_listen_ret = 0;
    CU_ASSERT_PTR_NULL(coap_new_endpoint(t_sctx, &addr, protos[i]));
    t_listen_ret = -1;
    CU_ASSERT_PTR_NULL(coap_new_endpoint(t_sctx, &addr, protos[i]));
    CU_ASSERT_EQUAL(t_listens, 3);
    coap_free_context(t_sctx);
    t_sctx = NULL;
  }
}

/* The print handler: its string is copied to the caller's buffer */
static const char *
t_print(coap_ns_link_t ns_link) {
  return ns_link == T_OTHER_ID ? NULL : "my-link";
}

static void
t_no_socket_print(void) {
  static const coap_no_socket_ops_t ops = {
    NULL, NULL, NULL, t_write, t_close, t_print
  };
  coap_address_t addr;
  char buf[64];
  char small[4];

  CU_ASSERT(coap_set_no_socket_ops(&ops));
  coap_address_set_no_socket(&addr, T_LISTEN_ID);
  memset(buf, 'x', sizeof(buf));
  CU_ASSERT(coap_print_ip_addr(&addr, buf, sizeof(buf)) == buf);
  CU_ASSERT_STRING_EQUAL(buf, "my-link");
  CU_ASSERT(coap_print_addr(&addr, (unsigned char *)buf, sizeof(buf)) > 0);
  CU_ASSERT_STRING_EQUAL(buf, "my-link");
  coap_print_ip_addr(&addr, small, sizeof(small));
  CU_ASSERT_STRING_EQUAL(small, "my-");
  /* NULL: the default */
  coap_address_set_no_socket(&addr, T_OTHER_ID);
  coap_print_ip_addr(&addr, buf, sizeof(buf));
  CU_ASSERT(strncmp(buf, "no-socket[0x", 12) == 0);
  CU_ASSERT(coap_set_no_socket_ops(&t_ops));
}

#if !COAP_DISABLE_TCP
/* What the write and close handlers call for their own session */
static int t_self_calls;
static int t_self_closes;
static uint8_t t_self_data[64];
static size_t t_self_len;

static ssize_t
t_self_write(coap_session_t *session, coap_ns_link_t ns_link,
             const uint8_t *data, size_t datalen) {
  coap_context_t *ctx = coap_session_get_context(session);
  coap_addr_tuple_t *link = ctx == t_cctx ? &t_client_link : &t_server_link;
  ssize_t ret = t_write(session, ns_link, data, datalen);

  if (t_self_calls) {
    size_t len = t_self_len;

    t_self_calls--;
    t_self_len = 0;
    if (len)
      CU_ASSERT(coap_no_socket_received(ctx, link, t_self_data, len));
    coap_no_socket_writable(ctx, link);
    if (t_self_closes)
      coap_no_socket_closed(ctx, link);
  }
  return ret;
}

static void
t_self_close(coap_session_t *session, coap_ns_link_t ns_link) {
  coap_context_t *ctx = coap_session_get_context(session);
  coap_addr_tuple_t *link = ctx == t_cctx ? &t_client_link : &t_server_link;

  t_close(session, ns_link);
  CU_ASSERT(!coap_no_socket_received(ctx, link, (const uint8_t *)"x", 1));
  coap_no_socket_writable(ctx, link);
  coap_no_socket_closed(ctx, link);
}

static void
t_no_socket_handler_calls(void) {
  static const coap_no_socket_ops_t ops = {
    NULL, NULL, NULL, t_self_write, t_self_close, NULL
  };

  /* Received and writable, from the write of the response */
  CU_ASSERT_FATAL(t_open_tcp());
  CU_ASSERT(coap_set_no_socket_ops(&ops));
  t_get("test");
  CU_ASSERT(t_c2s.len <= sizeof(t_self_data));
  memcpy(t_self_data, t_c2s.buf, t_c2s.len);
  t_self_len = t_c2s.len;
  t_self_closes = 0;
  t_self_calls = 1;
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_self_calls, 0);
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 2);

  /* Writable, from a write that took only part */
  t_c2s.credit = 3;
  t_self_calls = 1;
  CU_ASSERT(t_get("test") != COAP_INVALID_MID);
  t_c2s.credit = T_UNLIMITED;
  coap_no_socket_writable(t_cctx, &t_client_link);
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 3);

  /* The same, from the write of what was held back */
  t_c2s.credit = 3;
  CU_ASSERT(t_get("test") != COAP_INVALID_MID);
  t_c2s.credit = 2;
  t_self_calls = 1;
  coap_no_socket_writable(t_cctx, &t_client_link);
  t_c2s.credit = T_UNLIMITED;
  coap_no_socket_writable(t_cctx, &t_client_link);
  CU_ASSERT(t_to_server(T_UNLIMITED));
  CU_ASSERT(t_to_client(T_UNLIMITED));
  CU_ASSERT_EQUAL(t_responses, 4);

  /* Closed, from the write of a request, and of a response */
  t_self_closes = 1;
  t_self_calls = 1;
  t_get("test");
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT(coap_session_get_state(t_client) == COAP_SESSION_STATE_NONE);
  t_close_all();
  CU_ASSERT_EQUAL(t_c2s.closes, 1);
  CU_ASSERT_EQUAL(t_s2c.closes, 1);

  CU_ASSERT_FATAL(t_open_tcp());
  CU_ASSERT(coap_set_no_socket_ops(&ops));
  t_get("test");
  t_self_calls = 1;
  t_to_server(T_UNLIMITED);
  CU_ASSERT_EQUAL(t_self_calls, 0);
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
  coap_io_process(t_sctx, COAP_IO_NO_WAIT);
  CU_ASSERT_PTR_NULL(t_server_session());
  t_close_all();
  CU_ASSERT_EQUAL(t_s2c.closes, 1);
  t_self_closes = 0;
  CU_ASSERT(coap_set_no_socket_ops(&t_ops));
}
#endif /* !COAP_DISABLE_TCP */

/* Addresses, arguments and no handlers (so this is the first test) */
static void
t_no_socket_bad_args(void) {
  coap_context_t *ctx;
  coap_address_t addr;
  coap_addr_tuple_t link;
  coap_ns_link_t ns_link = (coap_ns_link_t)(uintptr_t)0x12345678;
  static const coap_no_socket_ops_t no_write = { t_create, NULL, NULL, NULL, NULL, NULL };

  CU_ASSERT(coap_af_no_socket_is_supported());
  CU_ASSERT(coap_address_set_no_socket(&addr, ns_link));
  CU_ASSERT(coap_is_af_no_socket(&addr));
  CU_ASSERT(coap_address_get_no_socket_id(&addr) == ns_link);
  CU_ASSERT(coap_address_get_port(&addr) == 0);
  {
    unsigned char buf[64];

    CU_ASSERT(coap_print_addr(&addr, buf, sizeof(buf)) > 0);
    CU_ASSERT_STRING_EQUAL((char *)buf, "no-socket[0x12345678]");
  }
  {
    coap_address_t other;

    coap_address_set_no_socket(&other, ns_link);
    CU_ASSERT(coap_address_equals(&addr, &other));
    coap_address_set_no_socket(&other, T_OTHER_ID);
    CU_ASSERT(coap_address_get_no_socket_id(&other) == T_OTHER_ID);
    CU_ASSERT(!coap_address_equals(&addr, &other));
    coap_address_set_no_socket(&other, NULL);
    CU_ASSERT(coap_is_af_no_socket(&other));
    CU_ASSERT_PTR_NULL(coap_address_get_no_socket_id(&other));
    CU_ASSERT(!coap_address_equals(&addr, &other));
    /* Not an AF_NO_SOCKET address */
    coap_address_init(&other);
    CU_ASSERT_PTR_NULL(coap_address_get_no_socket_id(&other));
  }
  {
    /* The pointer does not change the size of coap_address_t */
    struct {
      socklen_t size;
      union {
        struct sockaddr         sa;
        struct sockaddr_in      sin;
        struct sockaddr_in6     sin6;
        struct coap_sockaddr_un cun;
      } addr;
    } without_ns;

    CU_ASSERT_EQUAL(sizeof(coap_address_t), sizeof(without_ns));
  }

  ctx = coap_new_context(NULL);
  CU_ASSERT_PTR_NOT_NULL_FATAL(ctx);
  /* No handlers: no endpoint or session */
  CU_ASSERT_PTR_NULL(coap_new_endpoint(ctx, &addr, COAP_PROTO_TCP));
  CU_ASSERT_PTR_NULL(coap_new_endpoint(ctx, &addr, COAP_PROTO_UDP));
  CU_ASSERT_PTR_NULL(coap_new_client_session3(ctx, NULL, &addr,
                                              COAP_PROTO_TCP, NULL, NULL, NULL));
  CU_ASSERT(!coap_set_no_socket_ops(&no_write));
  CU_ASSERT(!coap_set_no_socket_ops(NULL));
  CU_ASSERT_PTR_NULL(coap_new_endpoint(ctx, &addr, COAP_PROTO_UDP));

  /* Nothing to pass to */
  link.remote = addr;
  coap_address_set_no_socket(&link.local, NULL);
  CU_ASSERT(!coap_no_socket_received(ctx, &link, (const uint8_t *)"x", 1));
  coap_no_socket_writable(ctx, &link);
  coap_no_socket_closed(ctx, &link);
  link.local = addr;
  CU_ASSERT(!coap_no_socket_received(ctx, &link, (const uint8_t *)"x", 1));
  CU_ASSERT(!coap_no_socket_received(ctx, NULL, NULL, 0));
  coap_no_socket_writable(ctx, NULL);
  coap_no_socket_closed(ctx, NULL);
  coap_free_context(ctx);
}

static int
t_no_socket_tests_create(void) {
  t_connect_ret = 1;
  return 0;
}

static int
t_no_socket_tests_remove(void) {
  return 0;
}

CU_pSuite
t_init_no_socket_tests(void) {
  CU_pSuite suite;

  suite = CU_add_suite("AF_NO_SOCKET",
                       t_no_socket_tests_create,
                       t_no_socket_tests_remove);
  if (!suite) {                        /* signal error */
    fprintf(stderr, "W: cannot add AF_NO_SOCKET test suite (%s)\n",
            CU_get_error_msg());

    return NULL;
  }

#define NO_SOCKET_TEST(s,t)                                             \
  if (!CU_ADD_TEST(s,t)) {                                              \
    fprintf(stderr, "W: cannot add AF_NO_SOCKET test (%s)\n",           \
            CU_get_error_msg());                                        \
  }

  NO_SOCKET_TEST(suite, t_no_socket_bad_args);
  NO_SOCKET_TEST(suite, t_no_socket_host);
  NO_SOCKET_TEST(suite, t_no_socket_udp);
  NO_SOCKET_TEST(suite, t_no_socket_local);
  NO_SOCKET_TEST(suite, t_no_socket_listen);
  NO_SOCKET_TEST(suite, t_no_socket_print);
#if !COAP_DISABLE_TCP
  NO_SOCKET_TEST(suite, t_no_socket_csm_exchange);
  NO_SOCKET_TEST(suite, t_no_socket_accept_empty);
  NO_SOCKET_TEST(suite, t_no_socket_request_split);
  NO_SOCKET_TEST(suite, t_no_socket_write_blocked);
  NO_SOCKET_TEST(suite, t_no_socket_csm_write_blocked);
  NO_SOCKET_TEST(suite, t_no_socket_connect_later);
  NO_SOCKET_TEST(suite, t_no_socket_closed_by_app);
  NO_SOCKET_TEST(suite, t_no_socket_closed_by_libcoap);
  NO_SOCKET_TEST(suite, t_no_socket_write_fails);
  NO_SOCKET_TEST(suite, t_no_socket_received_while_in_use);
  NO_SOCKET_TEST(suite, t_no_socket_handler_calls);
  NO_SOCKET_TEST(suite, t_no_socket_no_fd);
#if COAP_WS_SUPPORT
  NO_SOCKET_TEST(suite, t_no_socket_ws);
#endif /* COAP_WS_SUPPORT */
#endif /* !COAP_DISABLE_TCP */

  return suite;
}

#else /* ! COAP_AF_NO_SOCKET_SUPPORT || ! COAP_CLIENT_SUPPORT || ! COAP_SERVER_SUPPORT */

CU_pSuite
t_init_no_socket_tests(void) {
  return NULL;
}

#endif /* ! COAP_AF_NO_SOCKET_SUPPORT || ! COAP_CLIENT_SUPPORT || ! COAP_SERVER_SUPPORT */
