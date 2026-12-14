/* libcoap unit tests
 *
 * Copyright (C) 2013,2015-2018,2022-2026 Olaf Bergmann <bergmann@tzi.org>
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
 * When a proxy entry is removed from proxy_list (which is memmove shifted),
 * the proxy_entry pointer cached in the client sessions must not silently
 * alias the entry that shifted into that slot - the next request would
 * otherwise be forwarded on the wrong upstream server.
 */
static int
t_proxy_static_request(coap_session_t *req_session, uint16_t mid,
                       coap_proxy_server_list_t *server_list) {
  coap_pdu_t *request = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET,
                                      mid, 1152);
  coap_pdu_t *response = coap_pdu_init(COAP_MESSAGE_ACK, 0, mid, 1152);
  int ret;

  if (!request || !response)
    return 0;
  coap_add_token(request, 1, (const uint8_t *)"s");
  ret = coap_proxy_forward_request(req_session, request, response, NULL,
                                   NULL, server_list) == 1;
  coap_delete_pdu(request);
  coap_delete_pdu(response);
  return ret;
}

static void
t_proxy_stale_entry(void) {
  static coap_proxy_server_t servers[2];
  static uint8_t host[] = "127.0.0.1";
  coap_proxy_server_list_t server_list;
  coap_address_t addr;
  coap_session_t *s1;
  coap_session_t *s2;
  coap_session_t *ongoing;
  coap_pdu_t *request;
  coap_pdu_t *response;
  int landed_5688 = 0;
  int landed_5689 = 0;
  coap_proxy_req_t *proxy_req;
  size_t i;
  size_t base;
  size_t i1 = (size_t)-1;
  size_t i2 = (size_t)-1;

  memset(servers, 0, sizeof(servers));
  for (i = 0; i < 2; i++) {
    servers[i].uri.host.s = host;
    servers[i].uri.host.length = sizeof(host) - 1;
    servers[i].uri.port = (uint16_t)(5688 + i);
    servers[i].uri.scheme = COAP_URI_SCHEME_COAP;
  }
  memset(&server_list, 0, sizeof(server_list));
  server_list.type = COAP_PROXY_FWD_STATIC;
  server_list.track_client_session = 1;
  server_list.entry = servers;
  server_list.entry_count = 2;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.addr.sin.sin_port = htons(5696);
  s1 = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(s1);
  s2 = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(s2);

  /*
   * next_entry starts at 0 and is incremented before use, so s1's first
   * request goes to server[1] (port 5689) and is cached. The stickiness
   * fast path would reuse that entry for a second s1 request, so s2 is
   * the second client: it gets server[0] (port 5688). Earlier tests in
   * this suite may already have left entries in ctx->proxy_list, so
   * only the count delta and incoming pointers are checked.
   */
  base = ctx->proxy_list_count;
  CU_ASSERT(t_proxy_static_request(s1, 0x1234, &server_list));
  CU_ASSERT(t_proxy_static_request(s2, 0x1235, &server_list));
  CU_ASSERT(ctx->proxy_list_count == base + 2);
  /*
   * Adding s2's entry may have realloc()ed proxy_list, so s1->proxy_entry
   * must not be dereferenced here; s1's upstream is checked via the list.
   */
  CU_ASSERT_PTR_NOT_NULL(s1->proxy_entry);

  for (i = 0; i < ctx->proxy_list_count; i++) {
    if (ctx->proxy_list[i].incoming == s1 &&
        ctx->proxy_list[i].uri.port == 5689)
      i1 = i;
    if (ctx->proxy_list[i].incoming == s2 &&
        ctx->proxy_list[i].uri.port == 5688)
      i2 = i;
  }
  CU_ASSERT(i1 != (size_t)-1);
  CU_ASSERT(i2 != (size_t)-1);
  /* s2 must sit immediately after s1 so removing s1 shifts s2 into that slot */
  CU_ASSERT(i1 + 1 == i2);
  if (i1 == (size_t)-1 || i2 != i1 + 1)
    return;
  /*
   * Adding s2 may realloc and move proxy_list, leaving s1->proxy_entry
   * pointing at the old allocation. Re-bind the cache to the live slot
   * so the test covers the memmove-shift case, which is how the cache
   * looks when the array has not moved.
   */
  s1->proxy_entry = &ctx->proxy_list[i1];
  s1->proxy_entry_id = ctx->proxy_list[i1].proxy_entry_id;

  /* Remove s1's port 5689 entry, as the timeout loop does */
  ongoing = ctx->proxy_list[i1].ongoing;
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ongoing);
  coap_lock_lock(return);
  CU_ASSERT(coap_proxy_remove_association(ongoing, 0) == 1);
  coap_lock_unlock();
  CU_ASSERT(ctx->proxy_list_count == base + 1);
  /* The cached pointer still names that slot, which now holds s2's entry */
  CU_ASSERT_PTR_NOT_NULL(s1->proxy_entry);
  if (s1->proxy_entry)
    CU_ASSERT(s1->proxy_entry->uri.port == 5688);

  /*
   * s1 sends its next request. The cached proxy_entry now aliases s2's
   * port 5688 entry; the request must not be forwarded on that entry.
   * After the stale pointer is rejected, round-robin next_entry selects
   * server[1] (port 5689) again.
   */
  request = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET, 0x1236, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0x1236, 1152);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(response);
  coap_add_token(request, 1, (const uint8_t *)"s");
  CU_ASSERT(coap_proxy_forward_request(s1, request, response, NULL,
                                       NULL, &server_list) == 1);
  for (i = 0; i < ctx->proxy_list_count; i++) {
    LL_FOREACH(ctx->proxy_list[i].proxy_req, proxy_req) {
      if (proxy_req->incoming == s1) {
        if (ctx->proxy_list[i].uri.port == 5688)
          landed_5688 = 1;
        if (ctx->proxy_list[i].uri.port == 5689)
          landed_5689 = 1;
      }
    }
  }
  CU_ASSERT(landed_5688 == 0);
  CU_ASSERT(landed_5689 == 1);
  coap_delete_pdu(request);
  coap_delete_pdu(response);

  coap_lock_lock(return);
  coap_proxy_remove_association(s1, 0);
  coap_proxy_remove_association(s2, 0);
  coap_lock_unlock();
  coap_session_release(s1);
  coap_session_release(s2);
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
  SESSION_TEST(suite, t_proxy_remove);
  SESSION_TEST(suite, t_proxy_stale_entry);
  SESSION_TEST(suite, t_proxy_dynamic_upstream);
  SESSION_TEST(suite, t_proxy_body_copy);
  SESSION_TEST(suite, t_proxy_forward_etag);
  SESSION_TEST(suite, t_proxy_timeout_wrap);
  SESSION_TEST(suite, t_proxy_cache_expire_wrap);
#endif /* COAP_PROXY_SUPPORT */

  return suite;
}
#endif /* COAP_CLIENT_SUPPORT */
