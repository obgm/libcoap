/* libcoap unit tests
 *
 * Copyright (C) 2013,2015-2018,2022-2027 Olaf Bergmann <bergmann@tzi.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see
 * README for terms of use.
 */

#include "test_common.h"
#include "test_proxy.h"

#if COAP_CLIENT_SUPPORT
#include <stdio.h>

#define ReturnIf_CU_ASSERT_PTR_NOT_NULL(value) \
  CU_ASSERT_PTR_NOT_NULL(value); \
  if ((void*)value == NULL) return;

static coap_context_t *ctx; /* Holds the coap context for most tests */
static coap_session_t *session; /* Holds a reference-counted session object */

/*
 * A 5.08 response that already has Hop-Limit 1 (e.g. relayed by a proxy
 * from an upstream server) is freed by the loop check and must be dropped.
 */
static void
t_proxy_508_hop_limit(void) {
  coap_address_t addr;
  coap_session_t *s;
  coap_pdu_t *pdu;
  uint8_t hop_limit = 1;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.addr.sin.sin_port = htons(5697);
  s = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(s);
  pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_RESPONSE_CODE(508),
                      coap_new_message_id(s), 1152);
  if (!pdu) {
    CU_FAIL("no pdu");
    coap_session_release(s);
    return;
  }
  coap_add_option(pdu, COAP_OPTION_HOP_LIMIT, 1, &hop_limit);
  coap_add_data(pdu, 9, (const uint8_t *)"192.0.2.1");

  CU_ASSERT(coap_send(s, pdu) == COAP_DROPPED_RESPONSE);
  coap_session_release(s);
}

#if COAP_PROXY_SUPPORT
static coap_pdu_t *
t_proxy_request(const char *proxy_uri) {
  coap_pdu_t *pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET,
                                  0x1234, 1152);

  if (pdu) {
    coap_add_token(pdu, 1, (const uint8_t *)"p");
    coap_add_option(pdu, COAP_OPTION_PROXY_URI, strlen(proxy_uri),
                    (const uint8_t *)proxy_uri);
  }
  return pdu;
}

static void
check_proxy_forward_etag(coap_pdu_code_t code) {
  static const uint8_t etag[] = { 0x00, 0x01 };
  static const uint8_t body[32] = { 'v' };
  const uint32_t maxage = code == COAP_RESPONSE_CODE_VALID ? 0 : UINT32_MAX;
  uint8_t buf[4];
  coap_tick_t start;
  const char *host = "proxy.test";
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_session_t *downstream;
  coap_resource_t *resource;
  coap_proxy_entry_t *entry;
  const coap_bin_const_t *token;
  coap_pdu_t *request = NULL;
  coap_pdu_t *ack = NULL;
  coap_pdu_t *upstream = NULL;
  coap_queue_t *node;
  coap_opt_iterator_t iter;
  coap_opt_t *opt;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  coap_context_set_block_mode(proxy, COAP_BLOCK_USE_LIBCOAP);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(downstream);
  if (!downstream)
    goto done;
  resource = coap_resource_proxy_uri_init(NULL, 1, &host);
  CU_ASSERT_PTR_NOT_NULL(resource);
  if (!resource)
    goto done;
  coap_add_resource(proxy, resource);
  request = t_proxy_request("coap://[::1]/etag");
  ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(request && ack);
  if (!request || !ack)
    goto done;
  coap_pdu_set_type(request, COAP_MESSAGE_CON);
  if (code == COAP_RESPONSE_CODE_VALID) {
    CU_ASSERT(coap_add_option(request, COAP_OPTION_ETAG, sizeof(etag), etag));
  } else {
    CU_ASSERT(coap_add_option(request, COAP_OPTION_BLOCK2, 0, NULL));
  }
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, resource,
                                       NULL, &servers));
  entry = proxy->proxy_list;
  CU_ASSERT(entry && entry->proxy_req && entry->ongoing);
  if (!entry || !entry->proxy_req || !entry->ongoing)
    goto done;
  token = entry->proxy_req->token_used;
  upstream = coap_new_pdu(COAP_MESSAGE_ACK, code, entry->ongoing);
  CU_ASSERT_PTR_NOT_NULL(upstream);
  if (!upstream)
    goto done;
  CU_ASSERT(coap_add_token(upstream, token->length, token->s));
  CU_ASSERT(coap_add_option(upstream, COAP_OPTION_ETAG, sizeof(etag), etag));
  CU_ASSERT(coap_add_option(upstream, COAP_OPTION_MAXAGE,
                            coap_encode_var_safe8(buf, sizeof(buf), maxage), buf));
  if (code == COAP_RESPONSE_CODE_CONTENT)
    CU_ASSERT(coap_add_data(upstream, sizeof(body), body));
  coap_ticks(&start);
  CU_ASSERT(coap_proxy_forward_response(entry->ongoing, upstream, NULL) ==
            COAP_RESPONSE_OK);
  /* The forwarded CON is in the retransmission queue until acknowledged. */
  for (node = proxy->sendqueue; node; node = node->next) {
    if (node->session != downstream)
      continue;
    CU_ASSERT(coap_pdu_get_code(node->pdu) == code);
    opt = coap_check_option(node->pdu, COAP_OPTION_ETAG, &iter);
    CU_ASSERT(opt && coap_opt_length(opt) == sizeof(etag) &&
              memcmp(coap_opt_value(opt), etag, sizeof(etag)) == 0);
    opt = coap_check_option(node->pdu, COAP_OPTION_MAXAGE, &iter);
    CU_ASSERT(opt && coap_decode_var_bytes8(coap_opt_value(opt), coap_opt_length(opt)) == maxage);
    if (code == COAP_RESPONSE_CODE_CONTENT)
      CU_ASSERT(downstream->lg_xmit &&
                downstream->lg_xmit->b.b2.maxage_expire >= (uint64_t)coap_ticks_to_rt(start) + maxage);
    break;
  }
  CU_ASSERT_PTR_NOT_NULL(node);
done:
  coap_delete_pdu(upstream);
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

static void
t_proxy_forward_etag(void) {
  check_proxy_forward_etag(COAP_RESPONSE_CODE_CONTENT);
  check_proxy_forward_etag(COAP_RESPONSE_CODE_VALID);
}

static int
t_proxy_timeouts_at(coap_context_t *proxy, coap_tick_t now, coap_tick_t *tim_rem) {
  int pending;

  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  pending = coap_proxy_check_timeouts(proxy, now, tim_rem);
  coap_lock_unlock();
  return pending;
}

static void
t_proxy_timeout_wrap(void) {
  const coap_tick_t start = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  const coap_tick_t now = start + COAP_TICKS_PER_SECOND / 2;
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_session_t *downstream;
  coap_proxy_entry_t *entry;
  coap_pdu_t *request;
  coap_pdu_t *ack = NULL;
  coap_tick_t wait = 0;
  coap_tick_t tim_rem = 0;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  request = t_proxy_request("coap://[::1]/wrap");
  if (downstream)
    ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(request && ack);
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  servers.idle_timeout_secs = 10;
  if (request && ack) {
    coap_pdu_set_type(request, COAP_MESSAGE_CON);
    CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, NULL,
                                         NULL, &servers));
  }
  entry = proxy->proxy_list;
  CU_ASSERT(entry && entry->ongoing);
  if (entry && entry->ongoing) {
    wait = COAP_MAX_TRANSMIT_WAIT_TICKS(entry->ongoing);
    entry->req_start_ticks = start;
    CU_ASSERT(t_proxy_timeouts_at(proxy, now, &tim_rem));
    CU_ASSERT_EQUAL(tim_rem, wait - COAP_TICKS_PER_SECOND / 2);
    CU_ASSERT_EQUAL(proxy->proxy_list_count, 1);
  }
  if (entry && proxy->proxy_list_count == 1) {
    entry->req_start_ticks = 0;
    entry->last_used = start;
    CU_ASSERT(t_proxy_timeouts_at(proxy, now, &tim_rem));
    CU_ASSERT_EQUAL(tim_rem, 10 * COAP_TICKS_PER_SECOND - COAP_TICKS_PER_SECOND / 2);
    CU_ASSERT_EQUAL(proxy->proxy_list_count, 1);
  }
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

static coap_pdu_t *
t_proxy_pass_response(coap_session_t *s COAP_UNUSED,
                      const coap_pdu_t *sent COAP_UNUSED,
                      coap_pdu_t *received,
                      coap_cache_key_t *cache_key COAP_UNUSED) {
  return received;
}

/* The upstream session is only timed out while a CON request is outstanding. */
static void
t_proxy_request_timer(void) {
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_session_t *downstream;
  coap_proxy_entry_t *entry;
  coap_pdu_t *lost;
  coap_pdu_t *request;
  coap_pdu_t *ack = NULL;
  coap_tick_t now;
  coap_tick_t tim_rem;
  int i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  coap_register_proxy_response_handler(proxy, t_proxy_pass_response);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  lost = t_proxy_request("coap://[::1]/lost");
  request = t_proxy_request("coap://[::1]/timer");
  if (downstream)
    ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(lost && request && ack);
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  if (lost && request && ack) {
    CU_ASSERT(coap_proxy_forward_request(downstream, lost, ack, NULL,
                                         NULL, &servers));
    coap_pdu_set_type(request, COAP_MESSAGE_CON);
    for (i = 0; i < 2; i++) {
      CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, NULL,
                                           NULL, &servers));
    }
  }
  entry = proxy->proxy_list;
  CU_ASSERT(entry && entry->ongoing);
  coap_ticks(&now);
  for (i = 0; i < 2 && entry && entry->proxy_req; i++) {
    const coap_bin_const_t *token = entry->proxy_req->token_used;
    coap_pdu_t *response = coap_new_pdu(COAP_MESSAGE_NON, COAP_RESPONSE_CODE_CONTENT,
                                        entry->ongoing);

    CU_ASSERT(t_proxy_timeouts_at(proxy, now, &tim_rem));
    CU_ASSERT_PTR_NOT_NULL(response);
    if (!response)
      break;
    coap_add_token(response, token->length, token->s);
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_proxy_process_incoming(entry->ongoing, response, NULL, entry->proxy_req, entry);
    coap_lock_unlock();
    coap_delete_pdu(response);
  }
  if (entry && entry->ongoing) {
    now += 2 * COAP_MAX_TRANSMIT_WAIT_TICKS(entry->ongoing);
    CU_ASSERT(!t_proxy_timeouts_at(proxy, now, &tim_rem));
    CU_ASSERT_EQUAL(proxy->proxy_list_count, 1);
  }
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_delete_pdu(lost);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

static void
t_proxy_cache_expire_wrap(void) {
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_session_t *downstream;
  coap_proxy_entry_t *entry = NULL;
  coap_proxy_req_t *proxy_req = NULL;
  coap_pdu_t *request = NULL;
  coap_pdu_t *notify = NULL;
  coap_pdu_t *ack = NULL;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  request = t_proxy_request("coap://[::1]/obs");
  coap_register_proxy_response_handler(proxy, t_proxy_pass_response);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  if (downstream)
    ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(request && ack);
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  if (request && ack && coap_add_option(request, COAP_OPTION_OBSERVE, 0, NULL) &&
      coap_proxy_forward_request(downstream, request, ack, NULL, NULL, &servers)) {
    entry = proxy->proxy_list;
    proxy_req = entry->proxy_req;
    notify = coap_new_pdu(COAP_MESSAGE_NON, COAP_RESPONSE_CODE_CONTENT, entry->ongoing);
  }
  CU_ASSERT_PTR_NOT_NULL(notify);
  if (notify) {
    coap_add_token(notify, proxy_req->token_used->length, proxy_req->token_used->s);
    coap_add_option(notify, COAP_OPTION_OBSERVE, 1, (const uint8_t *)"\x02");
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_proxy_process_incoming(entry->ongoing, notify, NULL, proxy_req, entry);
    coap_lock_unlock();
    CU_ASSERT_PTR_NOT_NULL(proxy_req->proxy_cache);
  }
  if (proxy_req && proxy_req->proxy_cache) {
    proxy_req->proxy_cache->expire = (coap_tick_t)0 - 10 * COAP_TICKS_PER_SECOND;
    CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, NULL, NULL, &servers));
    CU_ASSERT(entry->proxy_req && !entry->proxy_req->proxy_cache);
  }
  coap_delete_pdu(notify);
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

static int t_proxy_not_found; /* Number of 4.04 responses passed downstream */

static coap_pdu_t *
t_proxy_count_not_found(coap_session_t *s COAP_UNUSED,
                        const coap_pdu_t *sent COAP_UNUSED,
                        coap_pdu_t *received,
                        coap_cache_key_t *cache_key COAP_UNUSED) {
  if (coap_pdu_get_code(received) == COAP_RESPONSE_CODE_NOT_FOUND)
    t_proxy_not_found++;
  return received;
}

/* All the clients that share an observation are told when it ends. */
static void
t_proxy_observe_end(void) {
  static const coap_pdu_code_t code[] = {
    COAP_RESPONSE_CODE_CONTENT, COAP_RESPONSE_CODE_NOT_FOUND
  };
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_session_t *downstream[3];
  coap_proxy_entry_t *entry;
  coap_pdu_t *request;
  size_t i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  coap_register_proxy_response_handler(proxy, t_proxy_count_not_found);
  request = t_proxy_request("coap://[::1]/obs");
  CU_ASSERT(request && coap_add_option(request, COAP_OPTION_OBSERVE, 0, NULL));
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  t_proxy_not_found = 0;
  for (i = 0; i < 3; i++) {
    coap_pdu_t *ack = NULL;

    downstream[i] = coap_new_client_session(proxy, NULL,
                                            coap_session_get_addr_remote(session),
                                            COAP_PROTO_UDP);
    if (downstream[i])
      ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream[i]);
    CU_ASSERT(ack && coap_proxy_forward_request(downstream[i], request, ack, NULL,
                                                NULL, &servers));
    coap_delete_pdu(ack);
    entry = proxy->proxy_list;
    if (i != 1 && entry && entry->proxy_req) {
      const coap_bin_const_t *token = entry->proxy_req->token_used;
      coap_pdu_t *response = coap_new_pdu(COAP_MESSAGE_NON, code[i / 2], entry->ongoing);

      CU_ASSERT_PTR_NOT_NULL(response);
      if (response) {
        coap_add_token(response, token->length, token->s);
        if (i == 0)
          coap_add_option(response, COAP_OPTION_OBSERVE, 1, (const uint8_t *)"\x02");
        coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
        coap_proxy_process_incoming(entry->ongoing, response, NULL, entry->proxy_req, entry);
        coap_lock_unlock();
        coap_delete_pdu(response);
      }
    }
  }
  entry = proxy->proxy_list;
  CU_ASSERT_EQUAL(t_proxy_not_found, 3);
  CU_ASSERT(entry && !entry->proxy_req && !entry->rsp_cache);
  for (i = 0; i < 3; i++) {
    CU_ASSERT(downstream[i] && downstream[i]->ref_proxy_subs == 0);
    coap_session_release(downstream[i]);
  }
  coap_delete_pdu(request);
  coap_free_context(proxy);
}

/* An observation cannot start at a later block, so is not sent upstream. */
static void
t_proxy_observe_later_block(void) {
  static const struct {
    uint8_t observe;
    coap_option_num_t option;
    uint8_t block;
    int forwarded;
  } test[] = {
    { COAP_OBSERVE_ESTABLISH, COAP_OPTION_BLOCK2, 1 << 4, 0 },
    { COAP_OBSERVE_ESTABLISH, COAP_OPTION_Q_BLOCK2, 1 << 4, 0 },
    { COAP_OBSERVE_ESTABLISH, COAP_OPTION_BLOCK2, 2, 1 },
    { COAP_OBSERVE_CANCEL, COAP_OPTION_BLOCK2, 1 << 4, 1 }
  };
  size_t i;

  for (i = 0; i < sizeof(test) / sizeof(test[0]); i++) {
    coap_proxy_server_list_t servers = { 0 };
    coap_context_t *proxy = coap_new_context(NULL);
    coap_session_t *downstream;
    coap_pdu_t *request = t_proxy_request("coap://[::1]/obs");
    coap_pdu_t *ack = NULL;

    ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
    downstream = coap_new_client_session(proxy, NULL,
                                         coap_session_get_addr_remote(session),
                                         COAP_PROTO_UDP);
    if (downstream)
      ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
    CU_ASSERT(request && ack);
    servers.type = COAP_PROXY_FWD_DYNAMIC;
    if (request && ack) {
      CU_ASSERT(coap_insert_option(request, COAP_OPTION_OBSERVE, 1, &test[i].observe));
      CU_ASSERT(coap_insert_option(request, test[i].option, 1, &test[i].block));
      CU_ASSERT_EQUAL(coap_proxy_forward_request(downstream, request, ack, NULL,
                                                 NULL, &servers), test[i].forwarded);
      CU_ASSERT_EQUAL(coap_pdu_get_code(ack),
                      test[i].forwarded ? 0 : COAP_RESPONSE_CODE_BAD_REQUEST);
      CU_ASSERT_EQUAL(proxy->proxy_list_count, (size_t)test[i].forwarded);
    }
    coap_delete_pdu(ack);
    coap_delete_pdu(request);
    coap_session_release(downstream);
    coap_free_context(proxy);
  }
}

/*
 * Removing a tracked client session must drop its proxy requests from
 * every proxy entry, not just from the first one that tracks it.
 */
static void
t_proxy_remove(void) {
  coap_proxy_server_list_t server_list;
  coap_address_t addr;
  coap_session_t *incoming;
  coap_session_t *ongoing;
  coap_pdu_t *request;
  coap_pdu_t *response;
  coap_pdu_t *upstream_rsp;
  coap_bin_const_t token = { 0, NULL };
  size_t i;
  int found = 0;

  memset(&server_list, 0, sizeof(server_list));
  server_list.type = COAP_PROXY_FWD_DYNAMIC;
  server_list.track_client_session = 1;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.addr.sin.sin_port = htons(5699);
  incoming = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(incoming);
  response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0x1234, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(response);

  /*
   * A forward that fails (multicast not enabled) leaves a tracked entry
   * for incoming with no upstream session
   */
  request = t_proxy_request("coap://224.0.1.187/x");
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  CU_ASSERT(coap_proxy_forward_request(incoming, request, response, NULL,
                                       NULL, &server_list) == 0);
  coap_delete_pdu(request);

  /* A second upstream server, also tracked for incoming */
  request = t_proxy_request("coap://127.0.0.1:5698/y");
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  CU_ASSERT(coap_proxy_forward_request(incoming, request, response, NULL,
                                       NULL, &server_list) == 1);
  coap_delete_pdu(request);
  coap_delete_pdu(response);

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx->proxy_list);
  ongoing = NULL;
  for (i = 0; i < ctx->proxy_list_count; i++) {
    if (ctx->proxy_list[i].proxy_req) {
      ongoing = ctx->proxy_list[i].ongoing;
      token = *ctx->proxy_list[i].proxy_req->token_used;
    }
  }
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ongoing);
  coap_session_reference(ongoing);
  upstream_rsp = coap_pdu_init(COAP_MESSAGE_NON, COAP_RESPONSE_CODE(205),
                               0x4321, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(upstream_rsp);
  coap_add_token(upstream_rsp, token.length, token.s);

  /* As done on COAP_EVENT_SERVER_SESSION_DEL */
  coap_lock_lock(return);
  coap_proxy_remove_association(incoming, 0);
  coap_lock_unlock();

  for (i = 0; i < ctx->proxy_list_count; i++) {
    coap_proxy_req_t *proxy_req;

    if (ctx->proxy_list[i].incoming == incoming)
      CU_ASSERT_PTR_NULL(ctx->proxy_list[i].ongoing);
    LL_FOREACH(ctx->proxy_list[i].proxy_req, proxy_req) {
      if (proxy_req->incoming == incoming)
        found = 1;
    }
  }
  CU_ASSERT(found == 0);

  coap_session_release(incoming);

  /* A late upstream response must be ignored */
  CU_ASSERT(coap_proxy_forward_response(ongoing, upstream_rsp, NULL) ==
            COAP_RESPONSE_OK);
  coap_delete_pdu(upstream_rsp);
  coap_session_release(ongoing);
}

/*
 * A forward-dynamic proxy must send each request to the upstream server
 * given in its Proxy-Uri, not to the server an earlier request from the
 * same client session went to.
 */
static void
t_proxy_dynamic_upstream(void) {
  coap_proxy_server_list_t server_list;
  coap_address_t addr;
  coap_session_t *incoming;
  coap_pdu_t *request;
  coap_pdu_t *response;
  size_t i;
  int first = 0;
  int second = 0;

  memset(&server_list, 0, sizeof(server_list));
  server_list.type = COAP_PROXY_FWD_DYNAMIC;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.addr.sin.sin_port = htons(5695);
  incoming = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(incoming);

  response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0x1234, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(response);
  request = t_proxy_request("coap://127.0.0.1:5694/a");
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  CU_ASSERT(coap_proxy_forward_request(incoming, request, response, NULL,
                                       NULL, &server_list) == 1);
  coap_delete_pdu(request);
  coap_delete_pdu(response);

  response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0x1235, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(response);
  request = t_proxy_request("coap://127.0.0.2:5693/b");
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  CU_ASSERT(coap_proxy_forward_request(incoming, request, response, NULL,
                                       NULL, &server_list) == 1);
  coap_delete_pdu(request);
  coap_delete_pdu(response);

  for (i = 0; i < ctx->proxy_list_count; i++) {
    coap_proxy_req_t *proxy_req;

    LL_FOREACH(ctx->proxy_list[i].proxy_req, proxy_req) {
      if (proxy_req->incoming != incoming)
        continue;
      if (ctx->proxy_list[i].uri.port == 5694)
        first++;
      else if (ctx->proxy_list[i].uri.port == 5693)
        second++;
    }
  }
  CU_ASSERT(first == 1);
  CU_ASSERT(second == 1);

  coap_lock_lock(return);
  coap_proxy_remove_association(incoming, 0);
  coap_lock_unlock();
  coap_session_release(incoming);
}

static size_t t_proxy_body_len; /* Length of the last body passed downstream */

static coap_pdu_t *
t_proxy_record_body(coap_session_t *s COAP_UNUSED,
                    const coap_pdu_t *sent COAP_UNUSED,
                    coap_pdu_t *received,
                    coap_cache_key_t *cache_key COAP_UNUSED) {
  const uint8_t *data;

  coap_get_data(received, &t_proxy_body_len, &data);
  return received;
}

/* A block-wise upstream response is only passed on once it is complete. */
static void
t_proxy_upstream_blocks(void) {
  static const uint8_t body[32] = { 'v' };
  const char *host = "proxy.test";
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_resource_t *resource;
  coap_session_t *downstream;
  coap_session_t *ongoing;
  coap_pdu_t *request;
  coap_pdu_t *ack = NULL;
  uint8_t num;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  coap_register_proxy_response_handler(proxy, t_proxy_record_body);
  resource = coap_resource_proxy_uri_init(NULL, 1, &host);
  coap_add_resource(proxy, resource);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  request = t_proxy_request("coap://[::1]/blocks");
  if (downstream)
    ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(resource && request && ack);
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  if (resource && request && ack) {
    coap_pdu_set_type(request, COAP_MESSAGE_CON);
    CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, resource,
                                         NULL, &servers));
  }
  ongoing = proxy->proxy_list ? proxy->proxy_list->ongoing : NULL;
  CU_ASSERT(ongoing && ongoing->block_mode & COAP_BLOCK_SINGLE_BODY);
  t_proxy_body_len = 0;
  for (num = 0; num < 2 && ongoing && ongoing->block_mode & COAP_BLOCK_SINGLE_BODY; num++) {
    const coap_pdu_t *sent = proxy->sendqueue ? proxy->sendqueue->pdu : NULL;
    const uint8_t block = (uint8_t)(num << 4 | (num == 0) << 3);
    coap_pdu_t *response;

    CU_ASSERT_PTR_NOT_NULL(sent);
    if (!sent)
      break;
    CU_ASSERT_EQUAL(t_proxy_body_len, 0);
    response = coap_pdu_init(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE_CONTENT, sent->mid, 64);
    CU_ASSERT_PTR_NOT_NULL(response);
    if (!response)
      break;
    coap_add_token(response, sent->actual_token.length, sent->actual_token.s);
    coap_add_option(response, COAP_OPTION_BLOCK2, 1, &block);
    coap_add_data(response, 16, &body[num * 16]);
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_dispatch(proxy, ongoing, response);
    coap_lock_unlock();
    coap_delete_pdu(response);
  }
  CU_ASSERT_EQUAL(t_proxy_body_len, sizeof(body));
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

static void
check_proxy_block_error(coap_pdu_code_t code, const char *text, coap_pdu_code_t expected) {
  static const uint8_t block = 5 << 4;
  const char *host = "proxy.test";
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_resource_t *resource;
  coap_session_t *downstream;
  coap_pdu_t *request;
  coap_pdu_t *ack = NULL;
  coap_pdu_t *response = NULL;
  const coap_pdu_t *sent;
  coap_queue_t *node;
  const uint8_t *data;
  size_t length;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  coap_register_proxy_response_handler(proxy, t_proxy_pass_response);
  resource = coap_resource_proxy_uri_init(NULL, 1, &host);
  coap_add_resource(proxy, resource);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  request = t_proxy_request("coap://[::1]/error");
  if (downstream)
    ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(resource && request && ack);
  servers.type = COAP_PROXY_FWD_DYNAMIC | COAP_PROXY_BIT_STRIP;
  if (resource && request && ack) {
    coap_pdu_set_type(request, COAP_MESSAGE_CON);
    coap_insert_option(request, COAP_OPTION_BLOCK2, 1, &block);
    CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, resource,
                                         NULL, &servers));
  }
  sent = proxy->sendqueue ? proxy->sendqueue->pdu : NULL;
  CU_ASSERT_PTR_NOT_NULL(sent);
  if (sent)
    response = coap_pdu_init(COAP_MESSAGE_ACK, code, sent->mid, 64);
  CU_ASSERT_PTR_NOT_NULL(response);
  if (response) {
    coap_add_token(response, sent->actual_token.length, sent->actual_token.s);
    coap_add_data(response, strlen(text), (const uint8_t *)text);
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_dispatch(proxy, proxy->proxy_list->ongoing, response);
    coap_lock_unlock();
  }
  /* The forwarded CON is in the retransmission queue until acknowledged. */
  node = proxy->sendqueue;
  while (node && node->session != downstream)
    node = node->next;
  CU_ASSERT_PTR_NOT_NULL(node);
  if (node) {
    CU_ASSERT_EQUAL(coap_pdu_get_code(node->pdu), expected);
    if (code == expected)
      CU_ASSERT(coap_get_data(node->pdu, &length, &data) && length == strlen(text) &&
                memcmp(data, text, length) == 0);
  }
  coap_delete_pdu(response);
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

/* A client that asks for a later block still gets to see an error. */
static void
t_proxy_block_error(void) {
  check_proxy_block_error(COAP_RESPONSE_CODE(404), "Not Found", COAP_RESPONSE_CODE(404));
  check_proxy_block_error(COAP_RESPONSE_CODE(205), "short", COAP_RESPONSE_CODE(400));
}

static coap_response_t
t_proxy_forward_response(coap_session_t *s,
                         const coap_pdu_t *sent COAP_UNUSED,
                         const coap_pdu_t *received,
                         const coap_mid_t mid COAP_UNUSED) {
  return coap_proxy_forward_response(s, received, NULL);
}

static void
check_proxy_single_block(coap_proxy_response_handler_t handler) {
  static const uint8_t body[16] = { 'v' };
  static const uint8_t block = 1 << 4 | 1 << 3;
  static const uint8_t observe = 1;
  const char *host = "proxy.test";
  coap_proxy_server_list_t servers = { 0 };
  coap_context_t *proxy = coap_new_context(NULL);
  coap_resource_t *resource;
  coap_session_t *downstream;
  coap_pdu_t *request;
  coap_pdu_t *ack = NULL;
  coap_pdu_t *response = NULL;
  const coap_pdu_t *sent;
  coap_queue_t *node;
  coap_block_b_t passed;
  const uint8_t *data;
  size_t length;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(proxy);
  if (handler)
    coap_register_proxy_response_handler(proxy, handler);
  else
    coap_register_response_handler(proxy, t_proxy_forward_response);
  resource = coap_resource_proxy_uri_init(NULL, 1, &host);
  coap_add_resource(proxy, resource);
  downstream = coap_new_client_session(proxy, NULL,
                                       coap_session_get_addr_remote(session),
                                       COAP_PROTO_UDP);
  request = t_proxy_request("coap://[::1]/blocks");
  if (downstream)
    ack = coap_new_pdu(COAP_MESSAGE_ACK, 0, downstream);
  CU_ASSERT(resource && request && ack);
  servers.type = COAP_PROXY_FWD_DYNAMIC;
  if (resource && request && ack) {
    coap_pdu_set_type(request, COAP_MESSAGE_CON);
    CU_ASSERT(coap_proxy_forward_request(downstream, request, ack, resource,
                                         NULL, &servers));
  }
  sent = proxy->sendqueue ? proxy->sendqueue->pdu : NULL;
  CU_ASSERT_PTR_NOT_NULL(sent);
  if (sent)
    response = coap_pdu_init(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE_CONTENT, sent->mid, 64);
  CU_ASSERT_PTR_NOT_NULL(response);
  if (response) {
    coap_add_token(response, sent->actual_token.length, sent->actual_token.s);
    coap_add_option(response, COAP_OPTION_OBSERVE, 1, &observe);
    coap_add_option(response, COAP_OPTION_BLOCK2, 1, &block);
    coap_add_data(response, sizeof(body), body);
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_dispatch(proxy, proxy->proxy_list->ongoing, response);
    coap_lock_unlock();
    CU_ASSERT_PTR_NULL(proxy->proxy_list->rsp_cache);
  }
  /* The forwarded CON is in the retransmission queue until acknowledged. */
  node = proxy->sendqueue;
  while (node && node->session != downstream)
    node = node->next;
  CU_ASSERT_PTR_NOT_NULL(node);
  if (node) {
    CU_ASSERT(coap_get_block_b(downstream, node->pdu, COAP_OPTION_BLOCK2, &passed));
    CU_ASSERT(passed.num == 1 && passed.m == 1);
    CU_ASSERT(coap_get_data(node->pdu, &length, &data) && length == sizeof(body) &&
              memcmp(data, body, sizeof(body)) == 0);
  }
  coap_delete_pdu(response);
  coap_delete_pdu(ack);
  coap_delete_pdu(request);
  coap_session_release(downstream);
  coap_free_context(proxy);
}

/* A random access response is passed on as is, and is not cached. */
static void
t_proxy_single_block(void) {
  check_proxy_single_block(t_proxy_pass_response);
  check_proxy_single_block(NULL);
}

/*
 * The forward proxy must hand the upstream transfer its own copy of the
 * request body, not the caller's buffer, because that buffer (the reassembled
 * lg_srcv body) is freed once the incoming request has been handled while the
 * upstream Block1 transfer still needs the data for later blocks.
 */
static void
t_proxy_body_copy(void) {
  coap_proxy_server_list_t server_list;
  coap_address_t addr;
  coap_session_t *incoming;
  coap_session_t *ongoing;
  coap_pdu_t *request;
  coap_pdu_t *response;
  const size_t body_len = 1600;
  uint8_t *body;
  size_t i;
  coap_pdu_t *t_pdu;
  uint8_t buf[4];

  coap_debug_set_packet_loss("1-10");
  body = coap_malloc_type(COAP_STRING, body_len);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(body);
  for (i = 0; i < body_len; i++)
    body[i] = (uint8_t)i;

  coap_context_set_block_mode(ctx,
                              COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);

  memset(&server_list, 0, sizeof(server_list));
  server_list.type = COAP_PROXY_FWD_DYNAMIC;
  server_list.track_client_session = 1;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.addr.sin.sin_port = htons(5697);
  incoming = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(incoming);
  response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0x1234, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(response);

  request = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_POST, 0x1235, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  coap_add_token(request, 1, (const uint8_t *)"q");
  coap_add_option(request, COAP_OPTION_PROXY_URI,
                  strlen("coap://127.0.0.1:5696/z"),
                  (const uint8_t *)"coap://127.0.0.1:5696/z");
  /* Present the body as a single reassembled body owned outside the PDU */
  request->body_data = body;
  request->body_length = body_len;
  request->body_total = body_len;

  CU_ASSERT(coap_proxy_forward_request(incoming, request, response, NULL,
                                       NULL, &server_list) == 1);
  request->body_data = NULL;
  coap_delete_pdu(request);
  coap_delete_pdu(response);
  coap_free_type(COAP_STRING, body);

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx->proxy_list);
  ongoing = NULL;
  for (i = 0; i < ctx->proxy_list_count; i++) {
    if (ctx->proxy_list[i].proxy_req && ctx->proxy_list[i].ongoing &&
        ctx->proxy_list[i].ongoing->lg_xmit) {
      ongoing = ctx->proxy_list[i].ongoing;
      break;
    }
  }
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ongoing);

  /* Fake a 2.31 response to send the second block */
  t_pdu = ctx->proxy_list[i].ongoing->lg_xmit->sent_pdu;
  response = coap_pdu_init(COAP_MESSAGE_NON, COAP_RESPONSE_CODE(231), 0, 1152);
  response->mid = t_pdu->mid;
  coap_add_token(response, t_pdu->actual_token.length, t_pdu->actual_token.s);
  coap_add_option(response, COAP_OPTION_BLOCK1, coap_encode_var_safe(buf, sizeof(buf),
                  (0 << 4) |
                  (1 << 3) |
                  6),
                  buf);

  coap_lock_lock(return);
  coap_dispatch(ctx, ongoing, response);
  coap_lock_unlock();
  coap_delete_pdu(response);

  coap_lock_lock(return);
  coap_proxy_remove_association(incoming, 0);
  coap_lock_unlock();
  coap_session_release(incoming);
  coap_debug_set_packet_loss("0%");
}

/*
 * A FETCH body must not be able to impersonate an option in the cache
 * key.  The body below is byte for byte the digest encoding of a
 * Uri-Query option (number, length, value), so without domain
 * separation it collides with a request carrying that query and no
 * body, which poisons the not session based proxy observe cache.
 */
static void
t_proxy_cache_fetch_body_collision(void) {
  static const uint16_t ignore[] = { COAP_OPTION_ETAG, COAP_OPTION_RTAG,
                                     COAP_OPTION_BLOCK2, COAP_OPTION_Q_BLOCK2,
                                     COAP_OPTION_OSCORE
                                   };
  uint8_t body[32] = { 0 };
  size_t ofs = 0;
  uint16_t number = COAP_OPTION_URI_QUERY;
  uint32_t olen = 8;
  uint8_t observe = 0;
  coap_pdu_t *with_query;
  coap_pdu_t *with_body;
  coap_cache_key_t *key_query;
  coap_cache_key_t *key_body;

  memcpy(body + ofs, &number, sizeof(number));
  ofs += sizeof(number);
  memcpy(body + ofs, &olen, sizeof(olen));
  ofs += sizeof(olen);
  memcpy(body + ofs, "secret=1", 8);
  ofs += 8;

  with_query = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_FETCH,
                             0x1234, 512);
  with_body = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_FETCH,
                            0x1235, 512);
  CU_ASSERT_PTR_NOT_NULL(with_query);
  CU_ASSERT_PTR_NOT_NULL(with_body);
  if (!with_query || !with_body)
    goto done;
  coap_add_option(with_query, COAP_OPTION_OBSERVE, 1, &observe);
  coap_add_option(with_query, COAP_OPTION_URI_PATH, 1,
                  (const uint8_t *)"a");
  coap_add_option(with_query, COAP_OPTION_URI_QUERY, 8,
                  (const uint8_t *)"secret=1");
  coap_add_option(with_body, COAP_OPTION_OBSERVE, 1, &observe);
  coap_add_option(with_body, COAP_OPTION_URI_PATH, 1,
                  (const uint8_t *)"a");
  coap_add_data(with_body, ofs, body);

  key_query = coap_cache_derive_key_w_ignore(NULL, with_query,
                                             COAP_CACHE_NOT_SESSION_BASED,
                                             ignore,
                                             sizeof(ignore) / sizeof(ignore[0]));
  key_body = coap_cache_derive_key_w_ignore(NULL, with_body,
                                            COAP_CACHE_NOT_SESSION_BASED,
                                            ignore,
                                            sizeof(ignore) / sizeof(ignore[0]));
  CU_ASSERT_PTR_NOT_NULL(key_query);
  CU_ASSERT_PTR_NOT_NULL(key_body);
  if (key_query && key_body)
    CU_ASSERT(memcmp(key_query, key_body, sizeof(coap_cache_key_t)) != 0);
  coap_delete_cache_key(key_query);
  coap_delete_cache_key(key_body);
done:
  coap_delete_pdu(with_query);
  coap_delete_pdu(with_body);
}
#endif /* COAP_PROXY_SUPPORT */

/* This function creates a set of nodes for testing. These nodes
 * will exist for all tests and are modified by coap_insert_node()
 * and coap_remove_from_queue().
 */
static int
t_proxy_tests_create(void) {
  coap_address_t addr;
  coap_address_init(&addr);

  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(COAP_DEFAULT_PORT);

  ctx = coap_new_context(&addr);

  if (ctx != NULL) {
    session = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  }

  return (ctx == NULL) || (session == NULL);
}

static int
t_proxy_tests_remove(void) {
  coap_free_context(ctx);
  return 0;
}

CU_pSuite
t_init_proxy_tests(void) {
  CU_pSuite suite;

  suite = CU_add_suite("proxy",
                       t_proxy_tests_create, t_proxy_tests_remove);
  if (!suite) {                        /* signal error */
    fprintf(stderr, "W: cannot add proxy test suite (%s)\n",
            CU_get_error_msg());

    return NULL;
  }

#define SESSION_TEST(s,t)                                              \
  if (!CU_ADD_TEST(s,t)) {                                              \
    fprintf(stderr, "W: cannot add session test (%s)\n",              \
            CU_get_error_msg());                                      \
  }

  SESSION_TEST(suite, t_proxy_508_hop_limit);
#if COAP_PROXY_SUPPORT
  SESSION_TEST(suite, t_proxy_observe_later_block);
  SESSION_TEST(suite, t_proxy_remove);
  SESSION_TEST(suite, t_proxy_dynamic_upstream);
  SESSION_TEST(suite, t_proxy_upstream_blocks);
  SESSION_TEST(suite, t_proxy_block_error);
  SESSION_TEST(suite, t_proxy_single_block);
  SESSION_TEST(suite, t_proxy_body_copy);
  SESSION_TEST(suite, t_proxy_forward_etag);
  SESSION_TEST(suite, t_proxy_timeout_wrap);
  SESSION_TEST(suite, t_proxy_request_timer);
  SESSION_TEST(suite, t_proxy_cache_expire_wrap);
  SESSION_TEST(suite, t_proxy_observe_end);
  SESSION_TEST(suite, t_proxy_cache_fetch_body_collision);
#endif /* COAP_PROXY_SUPPORT */

  return suite;
}
#endif /* COAP_CLIENT_SUPPORT */
