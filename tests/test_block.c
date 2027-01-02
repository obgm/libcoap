/* libcoap unit tests
 *
 * Copyright (C) 2027 Alejandro Pacheco <alepacheco99@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see
 * README for terms of use.
 */

#include "test_common.h"
#include "test_block.h"

#if COAP_CLIENT_SUPPORT
#include <stdio.h>

#define ReturnIf_CU_ASSERT_PTR_NOT_NULL(value) \
  CU_ASSERT_PTR_NOT_NULL(value); \
  if ((void*)value == NULL) return;

#if COAP_SERVER_SUPPORT
static size_t large_app_calls;

static void
count_response_release(coap_session_t *session COAP_UNUSED, void *app_ptr) {
  unsigned int *count = app_ptr;
  (*count)++;
}

static void
t_block_response_etag(void) {
  static const uint8_t padded[] = { 0x00, 0x01 };
  static const uint8_t other = 0x02;
  static const uint8_t body[] = "updated";
  coap_context_t *ctx = coap_new_context(NULL);
  coap_session_t *session;
  coap_resource_t *resource;
  coap_address_t addr;
  coap_pdu_t *request;
  coap_pdu_t *response;
  const uint8_t *data;
  size_t length;
  unsigned int releases[2] = { 0 };
  int add_match;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx);
  coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP);
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(COAP_DEFAULT_PORT);
  session = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(session);
  if (!session)
    goto done;
  resource = coap_resource_init(coap_make_str_const("etag"), 0);
  CU_ASSERT_PTR_NOT_NULL(resource);
  if (!resource)
    goto done;
  coap_add_resource(ctx, resource);

  for (add_match = 0; add_match <= 1; add_match++) {
    request = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    response = coap_new_pdu(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE_CONTENT,
                            session);
    CU_ASSERT_PTR_NOT_NULL(request);
    CU_ASSERT_PTR_NOT_NULL(response);
    if (request && response) {
      CU_ASSERT(coap_add_option(request, COAP_OPTION_ETAG, sizeof(other), &other));
      CU_ASSERT(coap_add_option(request, COAP_OPTION_ETAG, sizeof(padded), padded));
      if (add_match)
        CU_ASSERT(coap_add_option(request, COAP_OPTION_ETAG, 1, &padded[1]));
      CU_ASSERT(coap_add_data_large_response(resource, session, request,
                                             response, NULL, 0, -1, 1,
                                             sizeof(body) - 1, body,
                                             count_response_release, &releases[add_match]));
      if (add_match) {
        coap_opt_iterator_t iter;
        coap_opt_t *opt = coap_check_option(response, COAP_OPTION_ETAG, &iter);

        CU_ASSERT(coap_pdu_get_code(response) == COAP_RESPONSE_CODE_VALID);
        CU_ASSERT(opt && coap_opt_length(opt) == 1 && coap_opt_value(opt)[0] == 1);
        CU_ASSERT(!coap_get_data(response, &length, &data));
      } else {
        CU_ASSERT(coap_pdu_get_code(response) == COAP_RESPONSE_CODE_CONTENT);
        CU_ASSERT(coap_get_data(response, &length, &data) &&
                  length == sizeof(body) - 1 &&
                  memcmp(data, body, length) == 0);
      }
    }
    coap_delete_pdu(response);
    coap_delete_pdu(request);
  }
done:
  coap_session_release(session);
  coap_free_context(ctx);
  CU_ASSERT(releases[0] == 1);
  CU_ASSERT(releases[1] == 1);
}

static int
large_app_get_data(coap_session_t *s COAP_UNUSED, size_t max, size_t offset,
                   uint8_t *data, size_t *length, void *app_ptr COAP_UNUSED) {
  large_app_calls++;
  if (offset >= 4096)
    return 0;
  *length = max < 4096 - offset ? max : 4096 - offset;
  memset(data, 'x', *length);
  return 1;
}

/* A 4.01 with Echo for a request built by coap_add_data_large_request_app()
 * must get the re-sent block from the application callback. */
static void
t_block_echo_get_func(void) {
  coap_context_t *l_ctx;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  size_t calls;
  uint8_t token = 0x5a;
  uint8_t rsp[] = { 0x51, 0x81, 0x12, 0x34, 0x5a,
                    0xd8, 0xef, 1, 2, 3, 4, 5, 6, 7, 8
                  };

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20011);

  l_ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_context_set_block_mode(l_ctx, COAP_BLOCK_USE_LIBCOAP);
  /* Something to receive the request so that the re-send succeeds */
  CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(l_ctx, &saddr, COAP_PROTO_UDP));
  l_session = coap_new_client_session(l_ctx, NULL, &saddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(l_session);
  if (!l_session)
    goto done;

  pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_PUT,
                      coap_new_message_id(l_session),
                      coap_session_max_pdu_size(l_session));
  CU_ASSERT_PTR_NOT_NULL(pdu);
  if (!pdu)
    goto done;
  coap_add_token(pdu, 1, &token);
  CU_ASSERT(coap_add_data_large_request_app(l_session, pdu, 4096, NULL,
                                            large_app_get_data, NULL) == 1);
  CU_ASSERT(coap_send(l_session, pdu) != COAP_INVALID_MID);

  calls = large_app_calls;
  coap_lock_lock(goto done);
  coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
  coap_lock_unlock();
  CU_ASSERT(large_app_calls > calls);

done:
  coap_free_context(l_ctx);
}

#if !COAP_DISABLE_TCP && COAP_IPV4_SUPPORT
static size_t bert_put_length;

typedef struct {
  size_t length;
  size_t next_offset;
} bert_source_t;

static int
bert_get_data(coap_session_t *session COAP_UNUSED, size_t max, size_t offset,
              uint8_t *data, size_t *length, void *app_ptr) {
  bert_source_t *source = app_ptr;

  CU_ASSERT_EQUAL(offset, source->next_offset);
  if (offset >= source->length)
    return 0;
  *length = max < source->length - offset ? max : source->length - offset;
  memset(data, 'x', *length);
  source->next_offset = offset + *length;
  return 1;
}

static void
bert_put_handler(coap_resource_t *resource COAP_UNUSED,
                 coap_session_t *session COAP_UNUSED, const coap_pdu_t *request,
                 const coap_string_t *query COAP_UNUSED, coap_pdu_t *response) {
  const uint8_t *data;
  size_t offset, total;

  coap_get_data_large(request, &bert_put_length, &data, &offset, &total);
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CHANGED);
}

static void
check_bert_callback_put(uint32_t limit, size_t length, size_t server_max) {
  const uint8_t token = 0x42;
  bert_source_t source = { length, 0 };
  coap_context_t *ctx = coap_new_context(NULL);
  coap_address_t addr;
  coap_endpoint_t *ep;
  coap_session_t *client = NULL;
  coap_resource_t *resource;
  coap_pdu_t *pdu;
  unsigned int i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx);
  coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
  coap_context_set_csm_max_message_size(ctx, limit);
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ep = coap_new_endpoint(ctx, &addr, COAP_PROTO_TCP);
  CU_ASSERT_PTR_NOT_NULL(ep);
  if (!ep)
    goto done;
  resource = coap_resource_init(coap_make_str_const("bert"), 0);
  CU_ASSERT_PTR_NOT_NULL(resource);
  if (!resource)
    goto done;
  coap_register_handler(resource, COAP_REQUEST_PUT, bert_put_handler);
  coap_add_resource(ctx, resource);
  client = coap_new_client_session(ctx, NULL, &ep->bind_addr, COAP_PROTO_TCP);
  CU_ASSERT_PTR_NOT_NULL(client);
  if (!client)
    goto done;
  /* For the server session only, which is created by the accept */
  coap_context_set_max_block_size(ctx, server_max);
  for (i = 0; i < 50 && client->state != COAP_SESSION_STATE_ESTABLISHED; i++)
    coap_io_process(ctx, 10);
  CU_ASSERT(client->csm_bert_rem_support);
  if (!client->csm_bert_rem_support)
    goto done;
  pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT, client);
  CU_ASSERT_PTR_NOT_NULL(pdu);
  if (!pdu)
    goto done;
  CU_ASSERT(coap_add_token(pdu, sizeof(token), &token));
  coap_add_option(pdu, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"bert");
  CU_ASSERT(coap_add_data_large_request_app(client, pdu, length, NULL,
                                            bert_get_data, &source));
  bert_put_length = 0;
  CU_ASSERT(coap_send(client, pdu) != COAP_INVALID_MID);
  for (i = 0; i < 50 && !bert_put_length; i++)
    coap_io_process(ctx, 10);
  CU_ASSERT_EQUAL(bert_put_length, length);
done:
  if (client)
    coap_session_release(client);
  coap_free_context(ctx);
}

static void
t_block_bert_callback_put(void) {
  /* One BERT unit per message, then room for several units per message. */
  check_bert_callback_put(1472, 4096, 0);
  check_bert_callback_put(4096, 4609, 0);
  /* The maximum block size is not for BERT */
  check_bert_callback_put(4096, 4609, 512);
}
#endif /* ! COAP_DISABLE_TCP && COAP_IPV4_SUPPORT */

#if COAP_IPV4_SUPPORT
static size_t upa_post_count;
static char upa_post_data[16];

static void
upa_post_handler(coap_resource_t *resource COAP_UNUSED,
                 coap_session_t *session COAP_UNUSED,
                 const coap_pdu_t *request,
                 const coap_string_t *query COAP_UNUSED,
                 coap_pdu_t *response) {
  size_t len;
  const uint8_t *data;

  upa_post_count++;
  upa_post_data[0] = '\000';
  if (coap_get_data(request, &len, &data) && len < sizeof(upa_post_data)) {
    memcpy(upa_post_data, data, len);
    upa_post_data[len] = '\000';
  }
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CHANGED);
}

static int
upa_send_post(coap_context_t *ctx, coap_session_t *session,
              const char *payload) {
  coap_pdu_t *pdu;
  uint8_t buf[4];
  uint8_t token[8];
  size_t token_len;
  size_t count = upa_post_count;
  unsigned int i;

  pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_POST, session);
  if (!pdu)
    return 0;
  coap_session_new_token(session, &token_len, token);
  coap_add_token(pdu, token_len, token);
  coap_add_option(pdu, COAP_OPTION_URI_PATH_ABB,
                  coap_encode_var_safe(buf, sizeof(buf), 1), buf);
  coap_add_data(pdu, strlen(payload), (const uint8_t *)payload);
  if (coap_send(session, pdu) == COAP_INVALID_MID)
    return 0;
  for (i = 0; i < 50 && upa_post_count == count; i++)
    coap_io_process(ctx, 10);
  return upa_post_count == count + 1;
}

/* A server that does not know a Uri-Path-Abbrev value returns 4.02.  The
 * client must then retry using the coap_upa_client_fallback() mapping, and
 * keep the payload for this and any later request on the session. */
static void
t_block_upa_client_fallback(void) {
  static coap_upa_abbrev_t fallback[] = { { 1, ".well-known/rd" } };
  coap_context_t *ctx = coap_new_context(NULL);
  coap_address_t addr;
  coap_endpoint_t *ep;
  coap_session_t *client = NULL;
  coap_resource_t *resource;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx);
  coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP);
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in);
  addr.addr.sin.sin_family = AF_INET;
  addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ep = coap_new_endpoint(ctx, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ep);
  if (!ep)
    goto done;
  resource = coap_resource_init(coap_make_str_const(".well-known/rd"), 0);
  CU_ASSERT_PTR_NOT_NULL(resource);
  if (!resource)
    goto done;
  coap_register_handler(resource, COAP_REQUEST_POST, upa_post_handler);
  coap_add_resource(ctx, resource);
  /* No coap_upa_server_mapping(), so the server rejects the abbreviation */
  coap_upa_client_fallback(fallback, 1);
  client = coap_new_client_session(ctx, NULL, &ep->bind_addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(client);
  if (!client)
    goto done;

  upa_post_count = 0;
  CU_ASSERT(upa_send_post(ctx, client, "first"));
  CU_ASSERT_STRING_EQUAL(upa_post_data, "first");
  CU_ASSERT(upa_send_post(ctx, client, "second"));
  CU_ASSERT_STRING_EQUAL(upa_post_data, "second");

done:
  coap_upa_client_fallback(NULL, 0);
  if (client)
    coap_session_release(client);
  coap_free_context(ctx);
}
#endif /* COAP_IPV4_SUPPORT */

/* Cancelling an observe whose request body was built by
 * coap_add_data_large_request_app() must get the body from the
 * application callback again. */
static void
t_block_cancel_observe_get_func(void) {
  coap_context_t *l_ctx;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  coap_binary_t tok;
  size_t calls;
  uint8_t token = 0x5b;
  uint8_t obs = 0;
  /* NON 2.05, token 0x5b, Observe 1 */
  uint8_t rsp[] = { 0x51, 0x45, 0x12, 0x35, 0x5b, 0x61, 0x01 };

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20012);

  l_ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_context_set_block_mode(l_ctx, COAP_BLOCK_USE_LIBCOAP);
  /* Something to receive the requests so that the sends succeed */
  CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(l_ctx, &saddr, COAP_PROTO_UDP));
  l_session = coap_new_client_session(l_ctx, NULL, &saddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(l_session);
  if (!l_session)
    goto done;

  pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET,
                      coap_new_message_id(l_session),
                      coap_session_max_pdu_size(l_session));
  CU_ASSERT_PTR_NOT_NULL(pdu);
  if (!pdu)
    goto done;
  coap_add_token(pdu, 1, &token);
  coap_add_option(pdu, COAP_OPTION_OBSERVE, 0, &obs);
  CU_ASSERT(coap_add_data_large_request_app(l_session, pdu, 4096, NULL,
                                            large_app_get_data, NULL) == 1);
  CU_ASSERT(coap_send(l_session, pdu) != COAP_INVALID_MID);

  /* Observe is now established */
  coap_lock_lock(goto done);
  coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
  coap_lock_unlock();

  calls = large_app_calls;
  tok.length = 1;
  tok.s = &token;
  CU_ASSERT(coap_cancel_observe(l_session, &tok, COAP_MESSAGE_NON) == 1);
  CU_ASSERT(large_app_calls > calls);

done:
  coap_free_context(l_ctx);
}

/* A cancel is sent as is if there is no observation that it can end. */
static void
t_block_cancel_observe_unknown(void) {
  coap_context_t *l_ctx;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  coap_mid_t mid;
  coap_binary_t tok;
  uint8_t token = 0x5d;
  uint8_t cancel = COAP_OBSERVE_CANCEL;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20014);

  l_ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_context_set_block_mode(l_ctx, COAP_BLOCK_USE_LIBCOAP);
  /* Something to receive the request so that the send succeeds */
  CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(l_ctx, &saddr, COAP_PROTO_UDP));
  l_session = coap_new_client_session(l_ctx, NULL, &saddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(l_session);
  if (!l_session)
    goto done;

  tok.length = 1;
  tok.s = &token;
  CU_ASSERT(coap_cancel_observe(l_session, &tok, COAP_MESSAGE_CON) == 0);

  pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                      coap_new_message_id(l_session),
                      coap_session_max_pdu_size(l_session));
  CU_ASSERT_PTR_NOT_NULL(pdu);
  if (!pdu)
    goto done;
  mid = coap_pdu_get_mid(pdu);
  coap_add_token(pdu, 1, &token);
  coap_add_option(pdu, COAP_OPTION_OBSERVE, 1, &cancel);
  CU_ASSERT(coap_send(l_session, pdu) == mid);
  CU_ASSERT(l_ctx->sendqueue && l_ctx->sendqueue->id == mid);

done:
  coap_free_context(l_ctx);
}

/* A request built by coap_add_data_large_request_app() for a single
 * block chosen by the application must get that block from the
 * application callback. */
static void
t_block_large_app_block_num(void) {
  coap_context_t *l_ctx;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  size_t calls;
  size_t len;
  const uint8_t *data;
  uint8_t token = 0x5c;
  uint8_t buf[4];

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20013);

  l_ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_context_set_block_mode(l_ctx, COAP_BLOCK_USE_LIBCOAP);
  l_session = coap_new_client_session(l_ctx, NULL, &saddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(l_session);
  if (!l_session)
    goto done;

  pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_PUT,
                      coap_new_message_id(l_session),
                      coap_session_max_pdu_size(l_session));
  CU_ASSERT_PTR_NOT_NULL(pdu);
  if (!pdu)
    goto done;
  coap_add_token(pdu, 1, &token);
  /* Block1 NUM 1, M 1, SZX 6 */
  coap_add_option(pdu, COAP_OPTION_BLOCK1,
                  coap_encode_var_safe(buf, sizeof(buf), (1 << 4) | (1 << 3) | 6),
                  buf);
  calls = large_app_calls;
  CU_ASSERT(coap_add_data_large_request_app(l_session, pdu, 4096, NULL,
                                            large_app_get_data, NULL) == 1);
  CU_ASSERT(large_app_calls > calls);
  CU_ASSERT(coap_get_data(pdu, &len, &data) && len > 0 && data[0] == 'x');
  coap_delete_pdu(pdu);

done:
  coap_free_context(l_ctx);
}
#endif /* COAP_SERVER_SUPPORT */

#if COAP_Q_BLOCK_SUPPORT
static size_t qblock2_len;
static unsigned int qblock2_calls;

static coap_response_t
qblock2_handler(coap_session_t *s COAP_UNUSED,
                const coap_pdu_t *sent COAP_UNUSED,
                const coap_pdu_t *received,
                const coap_mid_t mid COAP_UNUSED) {
  size_t len, offset, total;
  const uint8_t *data;

  qblock2_calls++;
  if (coap_get_data_large(received, &len, &data, &offset, &total))
    qblock2_len = len;
  return COAP_RESPONSE_OK;
}

static coap_pdu_t *
qblock2_response(coap_session_t *s, uint32_t blk, size_t size2) {
  static const uint8_t token[] = { 0x51, 0x42 };
  static const uint8_t etag[] = { 0x01 };
  uint8_t payload[16];
  uint8_t buf[4];
  coap_pdu_t *pdu;

  pdu = coap_pdu_init(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE(205),
                      coap_new_message_id_lkd(s), 256);
  if (!pdu)
    return NULL;
  memset(payload, 'a', sizeof(payload));
  coap_add_token(pdu, sizeof(token), token);
  coap_add_option(pdu, COAP_OPTION_ETAG, sizeof(etag), etag);
  coap_add_option(pdu, COAP_OPTION_Q_BLOCK2,
                  coap_encode_var_safe(buf, sizeof(buf), blk), buf);
  coap_add_option(pdu, COAP_OPTION_SIZE2,
                  coap_encode_var_safe(buf, sizeof(buf), size2), buf);
  coap_add_data(pdu, sizeof(payload), payload);
  return pdu;
}

/* Two 16 byte Q-Block2 responses, with the Q-Block2 and Size2 of each */
static void
qblock2_get_pair(uint32_t blk_first, size_t size2_first,
                 uint32_t blk_last, size_t size2_last) {
  static const uint8_t token[] = { 0x51, 0x42 };
  coap_context_t *qctx;
  coap_session_t *qsession;
  coap_address_t addr;
  coap_pdu_t *sent;
  coap_pdu_t *rcvd;

  qblock2_len = 0;
  qblock2_calls = 0;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20001);

  qctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(qctx);
  coap_context_set_block_mode(qctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY);
  coap_register_response_handler(qctx, qblock2_handler);
  qsession = coap_new_client_session(qctx, NULL, &addr, COAP_PROTO_UDP);
  if (!qsession) {
    CU_FAIL("no session");
    coap_free_context(qctx);
    return;
  }

  coap_lock_lock(return);
  sent = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                       coap_new_message_id_lkd(qsession), 64);
  CU_ASSERT_PTR_NOT_NULL(sent);
  if (sent) {
    coap_add_token(sent, sizeof(token), token);
    coap_add_option(sent, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");

    rcvd = qblock2_response(qsession, blk_first, size2_first);
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (rcvd) {
      coap_handle_response_get_block(qctx, qsession, sent, rcvd,
                                     COAP_RECURSE_OK);
      coap_delete_pdu_lkd(rcvd);
    }
    rcvd = qblock2_response(qsession, blk_last, size2_last);
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (rcvd) {
      coap_handle_response_get_block(qctx, qsession, sent, rcvd,
                                     COAP_RECURSE_OK);
      coap_delete_pdu_lkd(rcvd);
    }
    coap_delete_pdu_lkd(sent);
  }
  coap_lock_unlock();

  coap_session_release(qsession);
  coap_free_context(qctx);
}

static void
qblock2_get(size_t size2_first, size_t size2_last) {
  qblock2_get_pair((0 << 4) | (1 << 3) | 0, size2_first,
                   (1 << 4) | (0 << 3) | 0, size2_last);
}

/* A Q-Block2 body is only presented with the 32 bytes that were received */
static void
t_block_qblock2_size2(void) {
  /* Size2 changes on the last block */
  qblock2_get(32, 1000);
  CU_ASSERT(qblock2_len <= 32);
  /* Size2 larger than the body the last block ends */
  qblock2_get(1000, 1000);
  CU_ASSERT(qblock2_len <= 32);
  /* Consistent Size2 */
  qblock2_get(32, 32);
  CU_ASSERT(qblock2_calls == 1);
  CU_ASSERT(qblock2_len == 32);
}

/* Blocks of different sizes must not complete a body with unwritten gaps */
static void
t_block_qblock2_szx_change(void) {
  /* 16 bytes at offset 1024 (SZX 6), then 16 bytes at offset 0 (SZX 0) */
  qblock2_get_pair((1 << 4) | (0 << 3) | 6, 1040,
                   (0 << 4) | (1 << 3) | 0, 1040);
  CU_ASSERT(qblock2_calls == 0);
}
#endif /* COAP_Q_BLOCK_SUPPORT */

#if COAP_SERVER_SUPPORT
static unsigned int restart_calls;
static size_t restart_length;
static uint8_t restart_body[32];
static uint8_t restart_app_token[8];
static size_t restart_app_token_len;
static int restart_observed;

static coap_response_t
restart_response_handler(coap_session_t *session COAP_UNUSED,
                         const coap_pdu_t *sent COAP_UNUSED,
                         const coap_pdu_t *received,
                         const coap_mid_t mid COAP_UNUSED) {
  coap_bin_const_t token = coap_pdu_get_token(received);
  coap_opt_iterator_t iter;
  const uint8_t *data;
  size_t offset, total;

  restart_calls++;
  restart_app_token_len = token.length;
  if (token.length <= sizeof(restart_app_token))
    memcpy(restart_app_token, token.s, token.length);
  restart_observed = coap_check_option(received, COAP_OPTION_OBSERVE, &iter) != NULL;
  if (coap_get_data_large(received, &restart_length, &data, &offset, &total) &&
      restart_length <= sizeof(restart_body))
    memcpy(restart_body, data, restart_length);
  return COAP_RESPONSE_OK;
}

static coap_pdu_t *
restart_block_response(coap_session_t *session, const uint8_t *token,
                       size_t token_len, uint8_t etag, unsigned int num,
                       int observe, uint8_t value) {
  coap_pdu_t *pdu;
  uint8_t buf[4], payload[16], sequence = 2;

  pdu = coap_pdu_init(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE(205),
                      coap_new_message_id_lkd(session), 256);
  if (!pdu)
    return NULL;
  memset(payload, value, sizeof(payload));
  coap_add_token(pdu, token_len, token);
  coap_add_option(pdu, COAP_OPTION_ETAG, 1, &etag);
  if (observe)
    coap_add_option(pdu, COAP_OPTION_OBSERVE, 1, &sequence);
  coap_add_option(pdu, COAP_OPTION_BLOCK2,
                  coap_encode_var_safe(buf, sizeof(buf),
                                       (num << 4) | (num == 0 ? 8 : 0)), buf);
  coap_add_option(pdu, COAP_OPTION_SIZE2,
                  coap_encode_var_safe(buf, sizeof(buf), 32), buf);
  coap_add_data(pdu, sizeof(payload), payload);
  return pdu;
}

static void
check_restart(coap_pdu_code_t method, int observe, int changed_block_zero,
              int stateless_fetch, int overlap, int zero_without_observe) {
  static const uint8_t app_token[] = { 0x51, 0x42 };
  static const uint8_t fetch_body[] = "filter";
  coap_context_t *ctx;
  coap_session_t *session = NULL;
  coap_endpoint_t *endpoint;
  coap_address_t addr;
  coap_pdu_t *sent = NULL, *rcvd;
  coap_lg_crcv_t *lg;
  coap_queue_t *queue;
  coap_opt_iterator_t iter;
  coap_block_b_t block;
  uint8_t token[8], old_token[8];
  size_t token_len, old_len;
  int found = 0;

  restart_calls = 0;
  restart_length = 0;
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx);
  coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY |
                              (stateless_fetch ? COAP_BLOCK_STLESS_FETCH : 0));
  coap_register_response_handler(ctx, restart_response_handler);
  endpoint = coap_new_endpoint(ctx, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(endpoint);
  if (!endpoint)
    goto done;
  session = coap_new_client_session(ctx, NULL, &endpoint->bind_addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(session);
  if (!session)
    goto done;
  coap_session_set_nstart(session, 20);
  coap_lock_lock(goto done);
  sent = coap_pdu_init(COAP_MESSAGE_CON, method, coap_new_message_id_lkd(session), 256);
  CU_ASSERT_PTR_NOT_NULL(sent);
  if (!sent)
    goto unlock;
  coap_add_token(sent, sizeof(app_token), app_token);
  if (observe)
    coap_add_option(sent, COAP_OPTION_OBSERVE, 0, NULL);
  coap_add_option(sent, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");
  if (method == COAP_REQUEST_CODE_FETCH)
    coap_add_data(sent, sizeof(fetch_body) - 1, fetch_body);
  lg = coap_block_new_lg_crcv(session, sent, NULL);
  CU_ASSERT_PTR_NOT_NULL(lg);
  if (!lg)
    goto unlock;
  LL_PREPEND(session->lg_crcv, lg);

  rcvd = restart_block_response(session, app_token, sizeof(app_token), 1, 0, observe, 'a');
  CU_ASSERT_PTR_NOT_NULL(rcvd);
  if (!rcvd)
    goto unlock;
  coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
  coap_delete_pdu_lkd(rcvd);
  old_len = coap_encode_var_safe8(old_token, sizeof(old_token),
                                  STATE_TOKEN_FULL(lg->state_token, lg->retry_counter));

  rcvd = restart_block_response(session,
                                changed_block_zero && observe && !zero_without_observe ?
                                app_token : old_token,
                                changed_block_zero && observe && !zero_without_observe ?
                                sizeof(app_token) : old_len,
                                2, changed_block_zero ? 0 : 1,
                                changed_block_zero && observe && !zero_without_observe, 'b');
  CU_ASSERT_PTR_NOT_NULL(rcvd);
  if (!rcvd)
    goto unlock;
  coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
  coap_delete_pdu_lkd(rcvd);

  token_len = coap_encode_var_safe8(token, sizeof(token),
                                    STATE_TOKEN_FULL(lg->state_token, lg->retry_counter));
  LL_FOREACH(ctx->sendqueue, queue) {
    coap_bin_const_t actual = coap_pdu_get_token(queue->pdu);
    if (queue->session == session &&
        coap_get_block_b(session, queue->pdu, COAP_OPTION_BLOCK2, &block) &&
        block.num == (changed_block_zero ? 1U : 0U) &&
        actual.length == token_len && memcmp(actual.s, token, token_len) == 0) {
      const uint8_t *data = NULL;
      size_t length = 0;

      CU_ASSERT_PTR_NULL(coap_check_option(queue->pdu, COAP_OPTION_OBSERVE, &iter));
      if (stateless_fetch) {
        CU_ASSERT(coap_get_data(queue->pdu, &length, &data));
        CU_ASSERT(length == sizeof(fetch_body) - 1);
        if (length == sizeof(fetch_body) - 1)
          CU_ASSERT(memcmp(data, fetch_body, length) == 0);
      }
      found = 1;
    }
  }
  CU_ASSERT(found);

  if (overlap) {
    rcvd = restart_block_response(session, app_token, sizeof(app_token), 3, 0, 1, 'c');
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (!rcvd)
      goto unlock;
    coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
    coap_delete_pdu_lkd(rcvd);

    /* A delayed response to the superseded restart must also be ignored. */
    rcvd = restart_block_response(session, token, token_len, 2, 0, 0, 'b');
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (!rcvd)
      goto unlock;
    coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
    coap_delete_pdu_lkd(rcvd);
  }

  /* A delayed block from the superseded body must not restart it again. */
  rcvd = restart_block_response(session, old_token, old_len, 1, 1, 0, 'a');
  CU_ASSERT_PTR_NOT_NULL(rcvd);
  if (!rcvd)
    goto unlock;
  coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
  coap_delete_pdu_lkd(rcvd);
  CU_ASSERT(restart_calls == 0);

  if (!changed_block_zero && !overlap) {
    rcvd = restart_block_response(session, token, token_len, 2, 0, 0, 'b');
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (!rcvd)
      goto unlock;
    coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
    coap_delete_pdu_lkd(rcvd);
  }
  token_len = coap_encode_var_safe8(token, sizeof(token),
                                    STATE_TOKEN_FULL(lg->state_token, lg->retry_counter));
  rcvd = restart_block_response(session, token, token_len, overlap ? 3 : 2,
                                1, 0, overlap ? 'c' : 'b');
  CU_ASSERT_PTR_NOT_NULL(rcvd);
  if (!rcvd)
    goto unlock;
  coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
  coap_delete_pdu_lkd(rcvd);
  CU_ASSERT(restart_calls == 1);
  CU_ASSERT(restart_app_token_len == sizeof(app_token));
  CU_ASSERT(memcmp(restart_app_token, app_token, sizeof(app_token)) == 0);
  CU_ASSERT(restart_length == sizeof(restart_body));
  CU_ASSERT(restart_body[0] == (overlap ? 'c' : 'b') &&
            restart_body[31] == (overlap ? 'c' : 'b'));
  CU_ASSERT(restart_observed == observe);
  CU_ASSERT((session->lg_crcv != NULL) == observe);

  if (observe && session->lg_crcv) {
    rcvd = restart_block_response(session, app_token, sizeof(app_token), 4, 0, 1, 'd');
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (!rcvd)
      goto unlock;
    coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
    coap_delete_pdu_lkd(rcvd);
    token_len = coap_encode_var_safe8(token, sizeof(token),
                                      STATE_TOKEN_FULL(lg->state_token, lg->retry_counter));
    rcvd = restart_block_response(session, token, token_len, 4, 1, 0, 'd');
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (!rcvd)
      goto unlock;
    coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
    coap_delete_pdu_lkd(rcvd);
    CU_ASSERT(restart_calls == 2);
    CU_ASSERT(restart_observed);
    CU_ASSERT(restart_body[0] == 'd' && restart_body[31] == 'd');
  }

unlock:
  coap_delete_pdu_lkd(sent);
  coap_lock_unlock();
done:
  if (session)
    coap_session_release(session);
  coap_free_context(ctx);
}

static void
t_block_restart_body(void) {
  check_restart(COAP_REQUEST_CODE_GET, 1, 1, 0, 0, 0);
  check_restart(COAP_REQUEST_CODE_GET, 1, 1, 0, 0, 1);
  check_restart(COAP_REQUEST_CODE_GET, 1, 0, 0, 0, 0);
  check_restart(COAP_REQUEST_CODE_GET, 1, 0, 0, 1, 0);
  check_restart(COAP_REQUEST_CODE_GET, 0, 1, 0, 0, 0);
  check_restart(COAP_REQUEST_CODE_GET, 0, 0, 0, 0, 0);
  check_restart(COAP_REQUEST_CODE_FETCH, 1, 1, 1, 0, 0);
  check_restart(COAP_REQUEST_CODE_FETCH, 1, 0, 0, 0, 0);
  check_restart(COAP_REQUEST_CODE_FETCH, 1, 0, 1, 0, 0);
  check_restart(COAP_REQUEST_CODE_FETCH, 1, 0, 1, 1, 0);
}

static void
check_restart_large_fetch(int callback) {
  static const uint8_t app_token[] = { 0x51, 0x42 };
  static uint8_t body[4096];
  coap_context_t *ctx;
  coap_endpoint_t *endpoint;
  coap_session_t *session = NULL;
  coap_address_t addr;
  coap_pdu_t *sent = NULL, *rcvd;
  coap_lg_crcv_t *lg;
  coap_lg_xmit_t *old_xmit, *restart_xmit = NULL;
  coap_queue_t *queue;
  coap_block_b_t block;
  uint8_t token[8], restart_token[8];
  size_t token_len, restart_token_len = 0;
  unsigned int releases = 0;
  int found = 0, found_next = 0;

  memset(body, 'x', sizeof(body));
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx);
  coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY |
                              COAP_BLOCK_STLESS_FETCH);
  endpoint = coap_new_endpoint(ctx, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(endpoint);
  if (!endpoint)
    goto done;
  session = coap_new_client_session(ctx, NULL, &endpoint->bind_addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(session);
  if (!session)
    goto done;
  coap_session_set_nstart(session, 100);
  coap_lock_lock(goto done);
  sent = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_FETCH,
                       coap_new_message_id_lkd(session), 256);
  CU_ASSERT_PTR_NOT_NULL(sent);
  if (!sent)
    goto unlock;
  coap_add_token(sent, sizeof(app_token), app_token);
  coap_add_option(sent, COAP_OPTION_OBSERVE, 0, NULL);
  coap_add_option(sent, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");
  if (callback) {
    CU_ASSERT(coap_add_data_large_request_app_lkd(session, sent, sizeof(body),
                                                  count_response_release,
                                                  large_app_get_data, &releases));
  } else {
    CU_ASSERT(coap_add_data_large_request_lkd(session, sent, sizeof(body), body,
                                              count_response_release, &releases));
  }
  old_xmit = sent->lg_xmit;
  CU_ASSERT_PTR_NOT_NULL(old_xmit);
  if (!old_xmit)
    goto unlock;
  lg = coap_block_new_lg_crcv(session, sent, old_xmit);
  CU_ASSERT_PTR_NOT_NULL(lg);
  if (!lg)
    goto unlock;
  LL_PREPEND(session->lg_crcv, lg);
  CU_ASSERT_PTR_NOT_NULL(lg->obs_data);
  LL_DELETE(session->lg_xmit, old_xmit);
  coap_block_delete_lg_xmit(session, old_xmit);
  sent->lg_xmit = NULL;

  rcvd = restart_block_response(session, app_token, sizeof(app_token), 1, 0, 1, 'a');
  CU_ASSERT_PTR_NOT_NULL(rcvd);
  if (!rcvd)
    goto unlock;
  coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
  coap_delete_pdu_lkd(rcvd);
  token_len = coap_encode_var_safe8(token, sizeof(token),
                                    STATE_TOKEN_FULL(lg->state_token, lg->retry_counter));
  rcvd = restart_block_response(session, token, token_len, 2, 1, 0, 'b');
  CU_ASSERT_PTR_NOT_NULL(rcvd);
  if (!rcvd)
    goto unlock;
  coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
  coap_delete_pdu_lkd(rcvd);

  LL_FOREACH(ctx->sendqueue, queue) {
    coap_lg_xmit_t *xmit = queue->pdu->lg_xmit;
    if (queue->session == session &&
        coap_get_block_b(session, queue->pdu, COAP_OPTION_BLOCK2, &block) &&
        xmit && xmit->data_info) {
      CU_ASSERT(xmit->data_info->length == sizeof(body));
      CU_ASSERT((xmit->data_info->get_func != NULL) == callback);
      CU_ASSERT_PTR_EQUAL(xmit->data_info, lg->obs_data);
      CU_ASSERT(STATE_TOKEN_BASE(xmit->b.b1.state_token) !=
                STATE_TOKEN_BASE(lg->state_token));
      CU_ASSERT(STATE_TOKEN_BASE(coap_decode_var_bytes8(xmit->b.b1.app_token->s,
                                                        xmit->b.b1.app_token->length)) ==
                STATE_TOKEN_BASE(lg->state_token));
      if (block.num == 0) {
        found = 1;
        restart_xmit = xmit;
        restart_token_len = xmit->b.b1.app_token->length;
        CU_ASSERT(restart_token_len <= sizeof(restart_token));
        if (restart_token_len <= sizeof(restart_token))
          memcpy(restart_token, xmit->b.b1.app_token->s, restart_token_len);
      } else if (block.num == 1) {
        found_next = 1;
      }
    }
  }
  CU_ASSERT(found);
  CU_ASSERT(found_next);
  if (restart_xmit && restart_token_len <= sizeof(restart_token)) {
    size_t i;
    size_t blocks = (sizeof(body) + ((size_t)1 << (restart_xmit->blk_size + 4)) - 1) >>
                    (restart_xmit->blk_size + 4);
    uint8_t buf[4];

    for (i = 0; i + 1 < blocks; i++) {
      if (i == 0) {
        memcpy(token, restart_token, restart_token_len);
        token_len = restart_token_len;
      } else {
        token_len = coap_encode_var_safe8(token, sizeof(token),
                                          STATE_TOKEN_FULL(restart_xmit->b.b1.state_token,
                                                           restart_xmit->b.b1.count));
      }
      rcvd = coap_pdu_init(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE(231),
                           coap_new_message_id_lkd(session), 256);
      CU_ASSERT_PTR_NOT_NULL(rcvd);
      if (!rcvd)
        goto unlock;
      coap_add_token(rcvd, token_len, token);
      coap_add_option(rcvd, COAP_OPTION_BLOCK1,
                      coap_encode_var_safe(buf, sizeof(buf),
                                           (i << 4) | restart_xmit->blk_size), buf);
      CU_ASSERT(coap_handle_response_send_block(session, NULL, rcvd));
      coap_delete_pdu_lkd(rcvd);
    }
    token_len = coap_encode_var_safe8(token, sizeof(token),
                                      STATE_TOKEN_FULL(restart_xmit->b.b1.state_token,
                                                       restart_xmit->b.b1.count));
    rcvd = restart_block_response(session, token, token_len, 2, 0, 0, 'b');
    CU_ASSERT_PTR_NOT_NULL(rcvd);
    if (!rcvd)
      goto unlock;
    CU_ASSERT(!coap_handle_response_send_block(session, NULL, rcvd));
    CU_ASSERT(rcvd->actual_token.length == restart_token_len);
    if (rcvd->actual_token.length == restart_token_len)
      CU_ASSERT(memcmp(rcvd->actual_token.s, restart_token, restart_token_len) == 0);
    coap_handle_response_get_block(ctx, session, sent, rcvd, COAP_RECURSE_OK);
    coap_delete_pdu_lkd(rcvd);
    CU_ASSERT(lg->observe_set);
    CU_ASSERT(lg->etag[0] == 2);
  }
  LL_DELETE(session->lg_crcv, lg);
  coap_block_delete_lg_crcv(session, lg);
  CU_ASSERT(releases == 0);

unlock:
  coap_delete_pdu_lkd(sent);
  coap_lock_unlock();
done:
  if (session)
    coap_session_release(session);
  coap_free_context(ctx);
  CU_ASSERT(releases == 1);
}

static void
t_block_restart_large_fetch(void) {
  check_restart_large_fetch(0);
  check_restart_large_fetch(1);
}

#if COAP_OSCORE_SUPPORT
static uint8_t held_large_body[4000];
static uint8_t held_first_answered;
static unsigned int held_answers;

static coap_response_t
held_response_handler(coap_session_t *session COAP_UNUSED,
                      const coap_pdu_t *sent COAP_UNUSED,
                      const coap_pdu_t *received,
                      const coap_mid_t mid COAP_UNUSED) {
  if (held_answers++ == 0)
    held_first_answered = coap_pdu_get_token(received).s[0];
  return COAP_RESPONSE_OK;
}

static void
held_large_handler(coap_resource_t *resource, coap_session_t *session,
                   const coap_pdu_t *request, const coap_string_t *query,
                   coap_pdu_t *response) {
  if (coap_pdu_get_code(request) == COAP_REQUEST_CODE_PUT) {
    coap_pdu_set_code(response, COAP_RESPONSE_CODE(204));
    return;
  }
  coap_pdu_set_code(response, COAP_RESPONSE_CODE(205));
  coap_add_data_large_response(resource, session, request, response, query,
                               COAP_MEDIATYPE_APPLICATION_OCTET_STREAM, -1, 0,
                               sizeof(held_large_body), held_large_body, NULL,
                               NULL);
}

static void
held_small_handler(coap_resource_t *resource COAP_UNUSED,
                   coap_session_t *session COAP_UNUSED,
                   const coap_pdu_t *request COAP_UNUSED,
                   const coap_string_t *query COAP_UNUSED,
                   coap_pdu_t *response) {
  coap_pdu_set_code(response, COAP_RESPONSE_CODE(205));
}

/*
 * With OSCORE, the requests after the first one are held back until the server
 * has responded. The first block of a response, or the 2.31 for the first block
 * of the request, is such a response as well.
 */
static void
check_held_request(coap_pdu_code_t method) {
  static const char c_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"02\"\n";
  static const char s_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"02\"\n"
      "recipient_id,hex,\"01\"\n"
      "rfc8613_b_1_2,bool,false\n";
  const coap_str_const_t c_conf = { sizeof(c_conf_data) - 1,
                                    (const uint8_t *)c_conf_data
                                  };
  const coap_str_const_t s_conf = { sizeof(s_conf_data) - 1,
                                    (const uint8_t *)s_conf_data
                                  };
  coap_context_t *sctx = coap_new_context(NULL);
  coap_context_t *cctx = coap_new_context(NULL);
  coap_endpoint_t *endpoint = NULL;
  coap_session_t *session = NULL;
  coap_resource_t *large, *small;
  coap_address_t addr;
  coap_pdu_t *pdu;
  uint8_t token;
  int i;

  held_answers = 0;
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  if (sctx && cctx) {
    coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
    coap_context_set_block_mode(cctx, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
    coap_register_response_handler(cctx, held_response_handler);
    large = coap_resource_init(coap_make_str_const("l"), 0);
    coap_register_handler(large, COAP_REQUEST_GET, held_large_handler);
    coap_register_handler(large, COAP_REQUEST_PUT, held_large_handler);
    coap_add_resource(sctx, large);
    small = coap_resource_init(coap_make_str_const("s"), 0);
    coap_register_handler(small, COAP_REQUEST_GET, held_small_handler);
    coap_add_resource(sctx, small);
    CU_ASSERT(coap_context_oscore_server(sctx, coap_new_oscore_conf(s_conf, NULL,
                                         NULL, 0)));
    endpoint = coap_new_endpoint(sctx, &addr, COAP_PROTO_UDP);
  }
  if (endpoint)
    session = coap_new_client_session_oscore(cctx, NULL, &endpoint->bind_addr,
                                             COAP_PROTO_UDP,
                                             coap_new_oscore_conf(c_conf, NULL,
                                                 NULL, 0));
  CU_ASSERT_PTR_NOT_NULL(session);
  for (token = 1; session && token <= 2; token++) {
    pdu = coap_new_pdu(COAP_MESSAGE_CON, token == 1 ? method : COAP_REQUEST_CODE_GET,
                       session);
    CU_ASSERT_PTR_NOT_NULL(pdu);
    if (!pdu)
      break;
    coap_add_token(pdu, 1, &token);
    coap_add_option(pdu, COAP_OPTION_URI_PATH, 1,
                    (const uint8_t *)(token == 1 ? "l" : "s"));
    if (token == 1 && method == COAP_REQUEST_CODE_PUT)
      CU_ASSERT(coap_add_data_large_request(session, pdu, sizeof(held_large_body),
                                            held_large_body, NULL, NULL));
    CU_ASSERT(coap_send(session, pdu) != COAP_INVALID_MID);
  }
  for (i = 0; session && i < 50 && held_answers < 2; i++) {
    coap_io_process(sctx, 10);
    coap_io_process(cctx, 10);
  }
  CU_ASSERT(held_answers == 2);
  /* The body needs more blocks, so the small response is the first to come */
  CU_ASSERT(held_first_answered == 2);

  coap_free_context(cctx);
  coap_free_context(sctx);
}

static void
t_block_held_request(void) {
  if (coap_oscore_is_supported()) {
    check_held_request(COAP_REQUEST_CODE_GET);
    check_held_request(COAP_REQUEST_CODE_PUT);
  }
}
#endif /* COAP_OSCORE_SUPPORT */

static coap_pdu_t *
block1_request_payload(coap_session_t *s, coap_option_num_t opt, uint32_t blk,
                       size_t size1, const uint8_t *payload,
                       size_t payload_len) {
  static const uint8_t token[] = { 0x42, 0x31 };
  static const uint8_t rtag[] = { 0x02 };
  uint8_t buf[4];
  coap_pdu_t *pdu;

  pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT,
                      coap_new_message_id_lkd(s), 256 + payload_len);
  if (!pdu)
    return NULL;
  coap_add_token(pdu, sizeof(token), token);
  coap_add_option(pdu, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"y");
  coap_add_option(pdu, opt, coap_encode_var_safe(buf, sizeof(buf), blk), buf);
  coap_add_option(pdu, COAP_OPTION_SIZE1,
                  coap_encode_var_safe(buf, sizeof(buf), size1), buf);
  coap_add_option(pdu, COAP_OPTION_RTAG, sizeof(rtag), rtag);
  coap_add_data(pdu, payload_len, payload);
  return pdu;
}

/* Number of bodies that the server held at the end of block1_put_data() */
static size_t block1_bodies_left;

/*
 * Sends blocks with the given Block option values and payload lengths, all
 * with the given Size1. Returns what coap_handle_request_put_block() returns
 * for the last one, with the assembled body length and response code.
 */
static int
block1_put_data(coap_option_num_t opt, const uint32_t *blks,
                const size_t *payload_lens, size_t count, size_t size1,
                uint8_t *body, size_t body_size, size_t *len,
                coap_pdu_code_t *code, uint8_t blk_szx) {
  coap_lg_srcv_t *lg_srcv;
  coap_context_t *sctx;
  coap_session_t *ssession;
  coap_resource_t *resource;
  coap_address_t addr;
  coap_lg_srcv_t *free_lg_srcv;
  coap_pdu_t *request;
  coap_pdu_t *response;
  uint8_t *payload;
  size_t payload_len;
  size_t i;
  int added_block;
  int ret = -1;

  *len = 0;
  *code = 0;
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20002);

  sctx = coap_new_context(NULL);
  if (!sctx)
    return -1;
  coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY);
  coap_context_set_max_block_size(sctx, blk_szx);
  ssession = coap_new_client_session(sctx, NULL, &addr, COAP_PROTO_UDP);
  if (!ssession) {
    coap_free_context(sctx);
    return -1;
  }

  coap_lock_lock(return -1);
  resource = coap_resource_init(coap_make_str_const("y"), 0);
  if (resource) {
    coap_add_resource_lkd(sctx, resource);

    for (i = 0; i < count; i++) {
      ret = -1;
      payload_len = payload_lens ? payload_lens[i] : 16;
      payload = coap_malloc(payload_len);
      if (!payload)
        break;
      memset(payload, payload_lens ? (uint8_t)('b' + i) : 'b', payload_len);
      request = block1_request_payload(ssession, opt, blks[i], size1,
                                       payload, payload_len);
      coap_free(payload);
      response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
      *len = 0;
      if (request && response) {
        size_t offset, total;
        const uint8_t *data;

        ret = coap_handle_request_put_block(sctx, ssession, request, response,
                                            resource, NULL, &added_block,
                                            &free_lg_srcv);
        if (ret == 0 && coap_get_data_large(request, len, &data,
                                            &offset, &total) &&
            body && *len <= body_size)
          memcpy(body, data, *len);
        *code = response->code;
      }
      coap_delete_pdu_lkd(request);
      coap_delete_pdu_lkd(response);
    }
  }
  coap_lock_unlock();

  LL_COUNT(ssession->lg_srcv, lg_srcv, block1_bodies_left);
  coap_session_release(ssession);
  coap_free_context(sctx);
  return ret;
}

static int
block1_put(coap_option_num_t opt, const uint32_t *blks, size_t count,
           size_t size1, size_t *len, coap_pdu_code_t *code) {
  return block1_put_data(opt, blks, NULL, count, size1, NULL, 0, len, code, 0);
}

/* A Block1 body is presented with the length the last block ends at,
 * not the larger Size1 estimate */
static void
t_block_block1_size1(void) {
  static const uint32_t blks[] = { (0 << 4) | (1 << 3), (1 << 4) | (0 << 3) };
  coap_pdu_code_t code;
  size_t len;

  CU_ASSERT(block1_put(COAP_OPTION_BLOCK1, blks, 2, 1000, &len, &code) == 0);
  CU_ASSERT(len == 32);
#if COAP_Q_BLOCK_SUPPORT
  /* Q-Block1 Size1 is the body length, so must match the last block */
  CU_ASSERT(block1_put(COAP_OPTION_Q_BLOCK1, blks, 2, 1000, &len, &code) == 1);
  CU_ASSERT(code == COAP_RESPONSE_CODE(408));
#endif /* COAP_Q_BLOCK_SUPPORT */
}

/* Once the last Block1 block is in, no block can go past where it ends */
static void
t_block_block1_after_last(void) {
  static const uint32_t later[] = { (1 << 4) | (0 << 3), (2 << 4) | (1 << 3) };
  static const uint32_t shorter[] = { (2 << 4) | (0 << 3), (1 << 4) | (0 << 3) };
  static const uint32_t repeated[] = { (1 << 4) | (0 << 3), (1 << 4) | (0 << 3),
                                       (0 << 4) | (1 << 3)
                                     };
  coap_pdu_code_t code;
  size_t len;

  CU_ASSERT(block1_put(COAP_OPTION_BLOCK1, later, 2, 32, &len, &code) == 1);
  CU_ASSERT(code == COAP_RESPONSE_CODE(408));
  CU_ASSERT(block1_put(COAP_OPTION_BLOCK1, shorter, 2, 48, &len, &code) == 1);
  CU_ASSERT(code == COAP_RESPONSE_CODE(408));
  CU_ASSERT(block1_put(COAP_OPTION_BLOCK1, repeated, 3, 32, &len, &code) == 0);
  CU_ASSERT(len == 32);
}

static void
t_block_block1_szx_downshift(void) {
  static const uint32_t blocks[] = {
    (0 << 4) | (1 << 3) | 1,
    (2 << 4) | (0 << 3) | 0
  };
  static const size_t payload_lens[] = { 32, 16 };
  uint8_t body[48];
  uint8_t expected[48];
  coap_pdu_code_t code;
  size_t len;

  memset(expected, 'b', 32);
  memset(&expected[32], 'c', 16);
  memset(body, 0, sizeof(body));
  CU_ASSERT(block1_put_data(COAP_OPTION_BLOCK1, blocks, payload_lens, 2,
                            sizeof(body), body, sizeof(body),
                            &len, &code, 16) == 0);
  CU_ASSERT(len == sizeof(body));
  CU_ASSERT(memcmp(body, expected, sizeof(body)) == 0);
}

/*
 * The first block is larger than the maximum, so the rest of the body has blocks
 * of the maximum. A copy of the first packet that the network delivers late is
 * a repeat, and not a change of the size: the body completes.
 */
static void
t_block_block1_szx_downshift_late_copy(void) {
  static const uint32_t blocks[] = {
    (0 << 4) | (1 << 3) | 2,
    (2 << 4) | (1 << 3) | 1,
    (0 << 4) | (1 << 3) | 2,
    (3 << 4) | (0 << 3) | 1
  };
  static const size_t payload_lens[] = { 64, 32, 64, 32 };
  uint8_t body[128];
  uint8_t expected[128];
  coap_pdu_code_t code;
  size_t len;

  memset(expected, 'b', 64);
  memset(&expected[64], 'c', 32);
  memset(&expected[96], 'e', 32);
  memset(body, 0, sizeof(body));
  CU_ASSERT(block1_put_data(COAP_OPTION_BLOCK1, blocks, payload_lens, 4,
                            sizeof(body), body, sizeof(body),
                            &len, &code, 32) == 0);
  CU_ASSERT(len == sizeof(body));
  CU_ASSERT(memcmp(body, expected, sizeof(body)) == 0);
}

/*
 * The first block sets the block size of the body. A change of the size after
 * that is refused, with or without a maximum block size, and nothing of the
 * body is kept.
 */
static void
t_block_block1_size_change(const uint32_t *blocks, const size_t *payload_lens,
                           size_t count) {
  static const uint8_t max_sizes[] = { 0, 64 };
  coap_pdu_code_t code;
  size_t len;
  size_t i;

  for (i = 0; i < sizeof(max_sizes) / sizeof(max_sizes[0]); i++) {
    CU_ASSERT(block1_put_data(COAP_OPTION_BLOCK1, blocks, payload_lens, count,
                              256, NULL, 0, &len, &code, max_sizes[i]) == 1);
    CU_ASSERT(code == COAP_RESPONSE_CODE(400));
    CU_ASSERT(len == 0);
    CU_ASSERT(block1_bodies_left == 0);
  }
}

/* The maximum block size is an upper bound: smaller blocks are fine */
static void
t_block_block1_smaller_than_max(void) {
  static const uint32_t blocks[] = {
    (0 << 4) | (1 << 3) | 0,
    (1 << 4) | (1 << 3) | 0,
    (2 << 4) | (0 << 3) | 0
  };
  static const uint8_t max_sizes[] = { 32, 64, 128 };
  static const size_t payload_lens[] = { 16, 16, 16 };
  uint8_t body[48];
  uint8_t expected[48];
  coap_pdu_code_t code;
  size_t len;
  size_t i;

  memset(expected, 'b', 16);
  memset(&expected[16], 'c', 16);
  memset(&expected[32], 'd', 16);
  for (i = 0; i < sizeof(max_sizes) / sizeof(max_sizes[0]); i++) {
    memset(body, 0, sizeof(body));
    CU_ASSERT(block1_put_data(COAP_OPTION_BLOCK1, blocks, payload_lens, 3,
                              sizeof(body), body, sizeof(body),
                              &len, &code, max_sizes[i]) == 0);
    CU_ASSERT(code != COAP_RESPONSE_CODE(400));
    CU_ASSERT(len == sizeof(body));
    CU_ASSERT(memcmp(body, expected, sizeof(body)) == 0);
  }
}

static void
t_block_block1_szx_change_mid_body(void) {
  /* 32 byte blocks, then 16 (RFC 7959 2.5 numbering): at the second block */
  static const uint32_t smaller_second[] = {
    (0 << 4) | (1 << 3) | 1,
    (2 << 4) | (1 << 3) | 0
  };
  static const size_t smaller_second_lens[] = { 32, 16 };
  /* ... and at the third */
  static const uint32_t smaller_later[] = {
    (0 << 4) | (1 << 3) | 1,
    (1 << 4) | (1 << 3) | 1,
    (4 << 4) | (1 << 3) | 0
  };
  static const size_t smaller_later_lens[] = { 32, 32, 16 };
  /* 16 byte blocks, then 32: at the second block */
  static const uint32_t larger_second[] = {
    (0 << 4) | (1 << 3) | 0,
    (1 << 4) | (1 << 3) | 1
  };
  static const size_t larger_second_lens[] = { 16, 32 };
  /* ... and at the third (offset 32 is block 1 of 32 bytes) */
  static const uint32_t larger_later[] = {
    (0 << 4) | (1 << 3) | 0,
    (1 << 4) | (1 << 3) | 0,
    (1 << 4) | (1 << 3) | 1
  };
  static const size_t larger_later_lens[] = { 16, 16, 32 };

  t_block_block1_size_change(smaller_second, smaller_second_lens, 2);
  t_block_block1_size_change(smaller_later, smaller_later_lens, 3);
  t_block_block1_size_change(larger_second, larger_second_lens, 2);
  t_block_block1_size_change(larger_later, larger_later_lens, 3);
}

static void
t_block_block1_szx_gap(void) {
  static const uint32_t blocks[] = {
    (0 << 4) | (1 << 3) | 0,
    (1 << 4) | (0 << 3) | 6
  };
  static const size_t payload_lens[] = { 16, 1024 };
  coap_pdu_code_t code;
  size_t len;

  CU_ASSERT(block1_put_data(COAP_OPTION_BLOCK1, blocks, payload_lens, 2,
                            2048, NULL, 0, &len, &code, 0) == 1);
  CU_ASSERT(len == 0);
}

struct block1_restart_step {
  uint16_t mid;
  uint32_t blk;
  uint8_t token;
  uint8_t fill;
};

/*
 * Sends 16-byte Block1 blocks without a Request-Tag, with the given
 * Message IDs, and checks the assembled body of the completed transfer.
 */
static void
t_block_block1_restart_case(const struct block1_restart_step *steps,
                            size_t count, const uint8_t *expected,
                            size_t expected_len) {
  coap_context_t *sctx;
  coap_session_t *ssession;
  coap_resource_t *resource;
  coap_address_t addr;
  coap_lg_srcv_t *free_lg_srcv;
  size_t i;
  int added_block;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20006);

  sctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(sctx);
  coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY);
  ssession = coap_new_client_session(sctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ssession);
  if (!ssession) {
    coap_free_context(sctx);
    return;
  }

  coap_lock_lock(return);
  resource = coap_resource_init(coap_make_str_const("y"), 0);
  if (resource) {
    coap_add_resource_lkd(sctx, resource);

    for (i = 0; i < count; i++) {
      coap_pdu_t *request;
      coap_pdu_t *response;
      uint8_t payload[16];
      uint8_t buf[4];
      int ret;

      memset(payload, steps[i].fill, sizeof(payload));
      request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT,
                              steps[i].mid, 256);
      response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
      CU_ASSERT_PTR_NOT_NULL(request);
      CU_ASSERT_PTR_NOT_NULL(response);
      if (!request || !response) {
        coap_delete_pdu_lkd(response);
        coap_delete_pdu_lkd(request);
        break;
      }
      coap_add_token(request, 1, &steps[i].token);
      coap_add_option(request, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"y");
      coap_add_option(request, COAP_OPTION_BLOCK1,
                      coap_encode_var_safe(buf, sizeof(buf), steps[i].blk),
                      buf);
      coap_add_option(request, COAP_OPTION_SIZE1,
                      coap_encode_var_safe(buf, sizeof(buf), expected_len),
                      buf);
      coap_add_data(request, sizeof(payload), payload);
      ret = coap_handle_request_put_block(sctx, ssession, request, response,
                                          resource, NULL, &added_block,
                                          &free_lg_srcv);
      if (i + 1 < count) {
        /* Body incomplete: 2.31 Continue, handler not called yet */
        CU_ASSERT(ret == 1);
        CU_ASSERT(response->code == COAP_RESPONSE_CODE(231));
      } else {
        const uint8_t *data;
        size_t length;
        size_t offset;
        size_t total;

        CU_ASSERT(ret == 0);
        length = 0;
        CU_ASSERT(coap_get_data_large(request, &length, &data, &offset,
                                      &total) == 1);
        CU_ASSERT(length == expected_len);
        if (length == expected_len)
          CU_ASSERT(memcmp(data, expected, length) == 0);
      }
      coap_delete_pdu_lkd(response);
      coap_delete_pdu_lkd(request);
    }
  }
  coap_lock_unlock();

  coap_session_release(ssession);
  coap_free_context(sctx);
}

/*
 * Without a Request-Tag, a block 0 with a new Message ID restarts the
 * transfer and drops the abandoned body, while a late copy of the original
 * block 0 (same Message ID, arriving after block 1) must not.
 */
static void
t_block_block1_restart_and_late_copy(void) {
  static const struct block1_restart_step restart[] = {
    { 100, (0 << 4) | (1 << 3) | 0, 0x61, '0' },
    { 101, (0 << 4) | (1 << 3) | 0, 0x62, 'A' },
    { 102, (1 << 4) | (0 << 3) | 0, 0x62, 'B' },
  };
  static const struct block1_restart_step late_copy[] = {
    { 300, (0 << 4) | (1 << 3) | 0, 0x63, 'A' },
    { 301, (1 << 4) | (1 << 3) | 0, 0x63, 'B' },
    { 300, (0 << 4) | (1 << 3) | 0, 0x63, 'A' },
    { 302, (2 << 4) | (0 << 3) | 0, 0x63, 'C' },
  };
  uint8_t expected[48];

  memset(expected, 'A', 16);
  memset(&expected[16], 'B', 16);
  t_block_block1_restart_case(restart, 3, expected, 32);

  memset(&expected[32], 'C', 16);
  t_block_block1_restart_case(late_copy, 4, expected, 48);
}

/*
 * A block of one Block1 transfer must not be added to the body of another
 * transfer.  The two requests here differ only in their Uri-Path.
 */
static void
check_block1_other_request(int oscore) {
  static const uint8_t token_a[] = { 0x61 };
  static const uint8_t token_b[] = { 0x62 };
  coap_context_t *sctx;
  coap_session_t *ssession;
  coap_resource_t *res_a;
  coap_resource_t *res_b;
  coap_address_t addr;
  coap_lg_srcv_t *free_lg_srcv;
  coap_pdu_t *request;
  coap_pdu_t *response;
  const uint8_t *data;
  uint8_t payload[16];
  uint8_t buf[4];
  size_t length;
  size_t offset;
  size_t total;
  int added_block;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20004);

  sctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(sctx);
  coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY);
  ssession = coap_new_client_session(sctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ssession);
  if (!ssession) {
    coap_free_context(sctx);
    return;
  }

  coap_lock_lock(return);
#if COAP_OSCORE_SUPPORT
  if (oscore) {
    static const char conf_data[] =
        "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
        "sender_id,hex,\"01\"\n"
        "recipient_id,hex,\"02\"\n";
    const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                    (const uint8_t *)conf_data
                                  };

    CU_ASSERT(coap_context_oscore_server_lkd(sctx, coap_new_oscore_conf(conf, NULL,
                                             NULL, 0)));
    if (sctx->p_osc_ctx)
      coap_oscore_session_set_recipient_ctx(ssession,
                                            sctx->p_osc_ctx->recipient_chain);
    CU_ASSERT_PTR_NOT_NULL(ssession->recipient_ctx);
  }
#else /* ! COAP_OSCORE_SUPPORT */
  (void)oscore;
#endif /* ! COAP_OSCORE_SUPPORT */
  res_a = coap_resource_init(coap_make_str_const("a"), 0);
  res_b = coap_resource_init(coap_make_str_const("b"), 0);
  if (res_a && res_b) {
    coap_add_resource_lkd(sctx, res_a);
    coap_add_resource_lkd(sctx, res_b);

    /* PUT /a with the first of its two blocks */
    memset(payload, 'a', sizeof(payload));
    request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT,
                            coap_new_message_id_lkd(ssession), 256);
    response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
    if (request && response) {
      coap_add_token(request, sizeof(token_a), token_a);
      coap_add_option(request, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"a");
      coap_add_option(request, COAP_OPTION_BLOCK1,
                      coap_encode_var_safe(buf, sizeof(buf),
                                           (0 << 4) | (1 << 3) | 0), buf);
      coap_add_option(request, COAP_OPTION_SIZE1,
                      coap_encode_var_safe(buf, sizeof(buf), 32), buf);
      coap_add_data(request, sizeof(payload), payload);
      CU_ASSERT(coap_handle_request_put_block(sctx, ssession, request, response,
                                              res_a, NULL, &added_block,
                                              &free_lg_srcv) == 1);
    }
    coap_delete_pdu_lkd(response);
    coap_delete_pdu_lkd(request);

    /* PUT /b with the last block of its own, separate, transfer */
    memset(payload, 'b', sizeof(payload));
    request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT,
                            coap_new_message_id_lkd(ssession), 256);
    response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
    if (request && response) {
      coap_add_token(request, sizeof(token_b), token_b);
      coap_add_option(request, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"b");
      coap_add_option(request, COAP_OPTION_BLOCK1,
                      coap_encode_var_safe(buf, sizeof(buf),
                                           (1 << 4) | (0 << 3) | 0), buf);
      coap_add_option(request, COAP_OPTION_SIZE1,
                      coap_encode_var_safe(buf, sizeof(buf), 32), buf);
      coap_add_data(request, sizeof(payload), payload);
      /* Block 0 of /b is still missing, so no body goes to the handler */
      CU_ASSERT(coap_handle_request_put_block(sctx, ssession, request, response,
                                              res_b, NULL, &added_block,
                                              &free_lg_srcv) == 1);
      length = 0;
      coap_get_data_large(request, &length, &data, &offset, &total);
      CU_ASSERT(length == sizeof(payload));
      if (length == sizeof(payload))
        CU_ASSERT(memcmp(data, payload, length) == 0);
    }
    coap_delete_pdu_lkd(response);
    coap_delete_pdu_lkd(request);
  }
  coap_lock_unlock();

  coap_session_release(ssession);
  coap_free_context(sctx);
}

static void
t_block_block1_other_request(void) {
  check_block1_other_request(0);
  /* The same, with both of the requests from one OSCORE client */
  if (coap_oscore_is_supported())
    check_block1_other_request(1);
}

/*
 * The method is part of the Cache-Key, so a block of a PUT transfer must not
 * be added to the body of a POST transfer to the same resource.
 */
static void
t_block_block1_other_method(void) {
  static const uint8_t token_put[] = { 0x70 };
  static const uint8_t token_post[] = { 0x71 };
  coap_context_t *sctx;
  coap_session_t *ssession;
  coap_resource_t *resource;
  coap_address_t addr;
  coap_lg_srcv_t *free_lg_srcv;
  coap_pdu_t *request;
  coap_pdu_t *response;
  const uint8_t *data;
  uint8_t payload[16];
  uint8_t buf[4];
  size_t length;
  size_t offset;
  size_t total;
  int added_block;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20005);

  sctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(sctx);
  coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY);
  ssession = coap_new_client_session(sctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ssession);
  if (!ssession) {
    coap_free_context(sctx);
    return;
  }

  coap_lock_lock(return);
  resource = coap_resource_init(coap_make_str_const("a"), 0);
  if (resource) {
    coap_add_resource_lkd(sctx, resource);

    /* PUT /a with the first of its two blocks */
    memset(payload, 'p', sizeof(payload));
    request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT,
                            coap_new_message_id_lkd(ssession), 256);
    response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
    if (request && response) {
      coap_add_token(request, sizeof(token_put), token_put);
      coap_add_option(request, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"a");
      coap_add_option(request, COAP_OPTION_BLOCK1,
                      coap_encode_var_safe(buf, sizeof(buf),
                                           (0 << 4) | (1 << 3) | 0), buf);
      coap_add_option(request, COAP_OPTION_SIZE1,
                      coap_encode_var_safe(buf, sizeof(buf), 32), buf);
      coap_add_data(request, sizeof(payload), payload);
      CU_ASSERT(coap_handle_request_put_block(sctx, ssession, request, response,
                                              resource, NULL, &added_block,
                                              &free_lg_srcv) == 1);
    }
    coap_delete_pdu_lkd(response);
    coap_delete_pdu_lkd(request);

    /* POST /a with the last block of its own, separate, transfer */
    memset(payload, 'o', sizeof(payload));
    request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_POST,
                            coap_new_message_id_lkd(ssession), 256);
    response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
    if (request && response) {
      coap_add_token(request, sizeof(token_post), token_post);
      coap_add_option(request, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"a");
      coap_add_option(request, COAP_OPTION_BLOCK1,
                      coap_encode_var_safe(buf, sizeof(buf),
                                           (1 << 4) | (0 << 3) | 0), buf);
      coap_add_option(request, COAP_OPTION_SIZE1,
                      coap_encode_var_safe(buf, sizeof(buf), 32), buf);
      coap_add_data(request, sizeof(payload), payload);
      /* Block 0 of the POST is still missing, so no body goes to the handler */
      CU_ASSERT(coap_handle_request_put_block(sctx, ssession, request, response,
                                              resource, NULL, &added_block,
                                              &free_lg_srcv) == 1);
      length = 0;
      coap_get_data_large(request, &length, &data, &offset, &total);
      CU_ASSERT(length == sizeof(payload));
      if (length == sizeof(payload))
        CU_ASSERT(memcmp(data, payload, length) == 0);
    }
    coap_delete_pdu_lkd(response);
    coap_delete_pdu_lkd(request);
  }
  coap_lock_unlock();

  coap_session_release(ssession);
  coap_free_context(sctx);
}

#if COAP_Q_BLOCK_SUPPORT
static coap_pdu_t *
qblock2_get_blks(coap_session_t *s, const uint32_t *blks, size_t count) {
  static const uint8_t token[] = { 0x51, 0x32 };
  uint8_t buf[4];
  coap_pdu_t *pdu;
  size_t i;

  pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                      coap_new_message_id_lkd(s), 256);
  if (!pdu)
    return NULL;
  coap_add_token(pdu, sizeof(token), token);
  coap_add_option(pdu, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"z");
  for (i = 0; i < count; i++)
    coap_add_option(pdu, COAP_OPTION_Q_BLOCK2,
                    coap_encode_var_safe(buf, sizeof(buf), blks[i]), buf);
  return pdu;
}

/* Q-Block2 requests for blocks out of numerical order must all be sent,
 * with the highest numbered one going in the response */
static void
t_block_qblock2_out_of_order(void) {
  static const uint32_t first[] = { (0 << 4) | (1 << 3) };
  static const uint32_t later[] = { (5 << 4) | 0, (3 << 4) | 0 };
  static uint8_t body[16 * 8];
  coap_context_t *sctx;
  coap_session_t *ssession;
  coap_resource_t *resource;
  coap_address_t addr;
  coap_pdu_t *request;
  coap_pdu_t *response;
  coap_block_b_t block;

  memset(body, 'q', sizeof(body));
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20003);

  sctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(sctx);
  coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY);
  ssession = coap_new_client_session(sctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ssession);
  if (!ssession) {
    coap_free_context(sctx);
    return;
  }

  coap_lock_lock(return);
  resource = coap_resource_init(coap_make_str_const("z"), 0);
  CU_ASSERT_PTR_NOT_NULL(resource);
  if (resource) {
    coap_add_resource_lkd(sctx, resource);

    /* Set up the large response */
    request = qblock2_get_blks(ssession, first, 1);
    response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
    if (request && response) {
      response->code = COAP_RESPONSE_CODE(205);
      CU_ASSERT(coap_add_data_large_response_lkd(resource, ssession, request,
                                                 response, NULL,
                                                 COAP_MEDIATYPE_TEXT_PLAIN,
                                                 -1, 0, sizeof(body), body,
                                                 NULL, NULL) == 1);
    }
    coap_delete_pdu_lkd(request);
    coap_delete_pdu_lkd(response);

    request = qblock2_get_blks(ssession, later, 2);
    response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 256);
    if (request && response) {
      CU_ASSERT(coap_handle_request_send_block(ssession, request, response,
                                               resource, NULL) == 1);
      CU_ASSERT(response->code == COAP_RESPONSE_CODE(205));
      CU_ASSERT(coap_get_block_b(ssession, response, COAP_OPTION_Q_BLOCK2,
                                 &block) == 1);
      CU_ASSERT(block.num == 5);
    }
    coap_delete_pdu_lkd(request);
    coap_delete_pdu_lkd(response);
  }
  coap_lock_unlock();

  coap_session_release(ssession);
  coap_free_context(sctx);
}
#endif /* COAP_Q_BLOCK_SUPPORT */
#endif /* COAP_SERVER_SUPPORT */

/* A larger Size2 in a later block must not shrink the body and lose
 * blocks that have already been saved further on */
static void
t_block_build_body_total_change(void) {
  uint8_t later[16];
  uint8_t first[16];
  coap_binary_t *body;

  memset(later, 'L', sizeof(later));
  memset(first, 'F', sizeof(first));
  body = coap_block_build_body(NULL, sizeof(later), later, 80, 97);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(body);
  body = coap_block_build_body(body, sizeof(first), first, 0, 200);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(body);
  CU_ASSERT(body->length >= 96);
  if (body->length >= 96) {
    CU_ASSERT(memcmp(&body->s[0], first, sizeof(first)) == 0);
    CU_ASSERT(memcmp(&body->s[80], later, sizeof(later)) == 0);
  }
  coap_delete_binary(body);
}

static void
check_block2_timeout(coap_tick_t deadline, coap_tick_t now,
                     coap_tick_t remaining) {
  coap_lg_crcv_t lg_crcv = {
    .block_option = COAP_OPTION_BLOCK2,
    .last_type = COAP_MESSAGE_CON,
    .ref = 1 /* Keep the stack entry alive on expiry. */
  };
  coap_session_t session = {
    .proto = COAP_PROTO_UDP,
    .lg_crcv = &lg_crcv,
    .ack_timeout = COAP_DEFAULT_ACK_TIMEOUT,
    .ack_random_factor = COAP_DEFAULT_ACK_RANDOM_FACTOR,
    .max_retransmit = COAP_DEFAULT_MAX_RETRANSMIT
  };
  coap_tick_t tim_rem;
  int scheduled;

  lg_crcv.last_used = deadline - COAP_MAX_TRANSMIT_WAIT_TICKS(&session);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  scheduled = coap_block_check_lg_crcv_timeouts(&session, now, &tim_rem);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(scheduled, remaining != 0);
  if (remaining) {
    CU_ASSERT_PTR_EQUAL(session.lg_crcv, &lg_crcv);
    CU_ASSERT_EQUAL(tim_rem, remaining);
  } else {
    CU_ASSERT_PTR_NULL(session.lg_crcv);
  }
}

static void
t_block2_deadline_after_wrap(void) {
  check_block2_timeout(1, (coap_tick_t)-1, 2);
  check_block2_timeout(1, 0, 1);
  check_block2_timeout(1, 1, 0);
}

static void
t_block2_deadline_before_wrap(void) {
  check_block2_timeout((coap_tick_t)-1, 0, 0);
}

static void
t_block2_last_used_at_wrap(void) {
  /* MAX_TRANSMIT_WAIT with the default session parameters. */
  const coap_tick_t wait = 93 * COAP_TICKS_PER_SECOND;

  check_block2_timeout(wait, 0, wait);
  check_block2_timeout(wait, wait, 0);
}

static void
t_block2_updated_after_io_sample(void) {
  const coap_tick_t wait = 93 * COAP_TICKS_PER_SECOND;

  check_block2_timeout(wait, (coap_tick_t)-1, wait + 1);
}

#if COAP_SERVER_SUPPORT
/* A later Block2 request may negotiate to a smaller block size. */
static void
t_block2_late_size_change(void) {
  static uint8_t body[3000];
  /* Second request after a 1024-byte (SZX 6) first block: a smaller SZX
   * is accepted only at the block number pointing exactly past the first
   * block, num == 2^(6 - szx). SZX 0 used to divide by zero here. */
  static const struct {
    uint32_t num;
    uint8_t szx;
    int accept;
  } cases[] = {
    { 2, 5, 1 },  /* 512-byte blocks, offset 1024 */
    { 4, 4, 1 },  /* 256-byte blocks, offset 1024 */
    { 64, 0, 1 }, /* 16-byte blocks, offset 1024 */
    { 1, 0, 0 },  /* not on the first-block boundary: refused */
  };
  size_t i;

  for (i = 0; i < sizeof(body); i++)
    body[i] = (uint8_t)(i % 251);

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    coap_context_t *sctx;
    coap_session_t *ssession;
    coap_resource_t *resource;
    coap_address_t addr;
    coap_pdu_t *request;
    coap_pdu_t *response;
    coap_block_b_t block;
    uint8_t buf[4];
    size_t len;
    const uint8_t *data;
    size_t offset;
    size_t total;

    coap_address_init(&addr);
    addr.size = sizeof(struct sockaddr_in6);
    addr.addr.sin6.sin6_family = AF_INET6;
    addr.addr.sin6.sin6_addr = in6addr_loopback;
    addr.addr.sin6.sin6_port = htons(20004);

    sctx = coap_new_context(NULL);
    ReturnIf_CU_ASSERT_PTR_NOT_NULL(sctx);
    coap_context_set_block_mode(sctx, COAP_BLOCK_USE_LIBCOAP |
                                COAP_BLOCK_SINGLE_BODY);
    coap_context_set_max_block_size(sctx, 1024);
    ssession = coap_new_client_session(sctx, NULL, &addr, COAP_PROTO_UDP);
    CU_ASSERT_PTR_NOT_NULL(ssession);
    if (!ssession) {
      coap_free_context(sctx);
      return;
    }

    coap_lock_lock(return);
    resource = coap_resource_init(coap_make_str_const("z"), 0);
    CU_ASSERT_PTR_NOT_NULL(resource);
    if (resource) {
      coap_add_resource_lkd(sctx, resource);

      /* Establish a 1024-byte block transfer without a Block2 request. */
      request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                              coap_new_message_id_lkd(ssession), 256);
      CU_ASSERT_PTR_NOT_NULL(request);
      if (request) {
        coap_add_option(request, COAP_OPTION_URI_PATH, 1,
                        (const uint8_t *)"z");
        response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 1500);
        CU_ASSERT_PTR_NOT_NULL(response);
        if (response) {
          response->code = COAP_RESPONSE_CODE(205);
          CU_ASSERT(coap_add_data_large_response_lkd(resource, ssession, request,
                                                     response, NULL,
                                                     COAP_MEDIATYPE_TEXT_PLAIN,
                                                     -1, 0, sizeof(body), body,
                                                     NULL, NULL) == 1);
        }
        coap_delete_pdu_lkd(request);
        coap_delete_pdu_lkd(response);
      }

      /* Request the block after the first one at the smaller size. */
      request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                              coap_new_message_id_lkd(ssession), 256);
      CU_ASSERT_PTR_NOT_NULL(request);
      if (request) {
        coap_add_option(request, COAP_OPTION_URI_PATH, 1,
                        (const uint8_t *)"z");
        coap_add_option(request, COAP_OPTION_BLOCK2,
                        coap_encode_var_safe(buf, sizeof(buf),
                                             (cases[i].num << 4) | cases[i].szx),
                        buf);
        response = coap_pdu_init(COAP_MESSAGE_ACK, 0, 0, 1500);
        CU_ASSERT_PTR_NOT_NULL(response);
        if (response) {
          CU_ASSERT(coap_handle_request_send_block(ssession, request, response,
                                                   resource, NULL) == 1);
          if (cases[i].accept) {
            CU_ASSERT(response->code == COAP_RESPONSE_CODE(205));
            CU_ASSERT(coap_get_block_b(ssession, response, COAP_OPTION_BLOCK2,
                                       &block) == 1);
            CU_ASSERT(block.num == cases[i].num);
            CU_ASSERT(block.szx == cases[i].szx);
            CU_ASSERT(coap_get_data_large(response, &len, &data, &offset,
                                          &total) == 1);
            CU_ASSERT(len == (size_t)1 << (cases[i].szx + 4));
            /* Payload starts at offset 1024 in the body. */
            CU_ASSERT(data[0] == body[1024]);
          } else {
            CU_ASSERT(response->code == COAP_RESPONSE_CODE(400));
          }
        }
        coap_delete_pdu_lkd(request);
        coap_delete_pdu_lkd(response);
      }
    }
    coap_lock_unlock();

    coap_session_release(ssession);
    coap_free_context(sctx);
  }
}

static void
check_block1_timeout(coap_tick_t deadline, coap_tick_t now,
                     coap_tick_t remaining) {
  coap_context_t context = { .lg_srcv_cnt = 1 };
  coap_lg_srcv_t lg_srcv = {
    .block_option = COAP_OPTION_BLOCK1,
    .ref = 1 /* Keep the stack entry alive on expiry. */
  };
  coap_session_t session = {
    .context = &context,
    .proto = COAP_PROTO_UDP,
    .lg_srcv = &lg_srcv,
    .ack_timeout = COAP_DEFAULT_ACK_TIMEOUT,
    .ack_random_factor = COAP_DEFAULT_ACK_RANDOM_FACTOR,
    .max_retransmit = COAP_DEFAULT_MAX_RETRANSMIT
  };
  coap_tick_t tim_rem;
  int scheduled;

  lg_srcv.last_used = deadline - COAP_MAX_TRANSMIT_WAIT_TICKS(&session);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  scheduled = coap_block_check_lg_srcv_timeouts(&session, now, &tim_rem);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(scheduled, remaining != 0);
  if (remaining) {
    CU_ASSERT_PTR_EQUAL(session.lg_srcv, &lg_srcv);
    CU_ASSERT_EQUAL(tim_rem, remaining);
  } else {
    CU_ASSERT_PTR_NULL(session.lg_srcv);
  }
}

static void
t_block1_deadline_at_wrap(void) {
  check_block1_timeout(0, (coap_tick_t)-1, 1);
  check_block1_timeout(0, 0, 0);
  check_block1_timeout((coap_tick_t)-1, 0, 0);
}

static void
t_block1_last_used_at_wrap(void) {
  /* MAX_TRANSMIT_WAIT with the default session parameters. */
  const coap_tick_t wait = 93 * COAP_TICKS_PER_SECOND;

  check_block1_timeout(wait, (coap_tick_t)-1, wait + 1);
  check_block1_timeout(wait, 0, wait);
  check_block1_timeout(wait, wait, 0);
}

/* The short timeout of an upload that has seen its last block, but still has
 * blocks missing, must not be used for the other uploads of the session. */
static void
t_block1_missing_block_timeout(void) {
  coap_context_t context = { .lg_srcv_cnt = 2 };
  coap_lg_srcv_t other = {
    .block_option = COAP_OPTION_BLOCK1,
    .last_used = COAP_TICKS_PER_SECOND,
    .ref = 1 /* Keep the stack entry alive on expiry. */
  };
  coap_lg_srcv_t missing = {
    .next = &other,
    .block_option = COAP_OPTION_BLOCK1,
    .last_used = 2 * COAP_TICKS_PER_SECOND,
    .no_more_seen = 1
  };
  coap_session_t session = {
    .context = &context,
    .proto = COAP_PROTO_UDP,
    .lg_srcv = &missing,
    .ack_timeout = COAP_DEFAULT_ACK_TIMEOUT,
    .ack_random_factor = COAP_DEFAULT_ACK_RANDOM_FACTOR,
    .max_retransmit = COAP_DEFAULT_MAX_RETRANSMIT
  };
  coap_tick_t tim_rem;

  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  CU_ASSERT(coap_block_check_lg_srcv_timeouts(&session, 11 * COAP_TICKS_PER_SECOND,
                                              &tim_rem) == 1);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(tim_rem, COAP_TICKS_PER_SECOND);
  CU_ASSERT_PTR_EQUAL(session.lg_srcv, &missing);
  CU_ASSERT_PTR_EQUAL(missing.next, &other);
}
#endif /* COAP_SERVER_SUPPORT */

static void
check_lg_xmit_timeout(int all_sent, coap_tick_t deadline, coap_tick_t now,
                      coap_tick_t remaining) {
  coap_context_t context;
  coap_pdu_t sent_pdu = {
    .type = COAP_MESSAGE_CON,
    .code = COAP_RESPONSE_CODE(205)
  };
  coap_lg_xmit_t lg_xmit = {
    .sent_pdu = &sent_pdu,
    .ref = 1 /* Keep the stack entry alive on expiry. */
  };
  coap_session_t session = {
    .proto = COAP_PROTO_UDP,
    .context = &context,
    .lg_xmit = &lg_xmit,
    .ack_timeout = COAP_DEFAULT_ACK_TIMEOUT,
    .ack_random_factor = COAP_DEFAULT_ACK_RANDOM_FACTOR,
    .max_retransmit = COAP_DEFAULT_MAX_RETRANSMIT,
#if COAP_Q_BLOCK_SUPPORT
    .non_timeout = COAP_DEFAULT_NON_TIMEOUT,
#endif /* COAP_Q_BLOCK_SUPPORT */
  };
#if COAP_Q_BLOCK_SUPPORT
  const coap_tick_t idle = 8 * COAP_NON_TIMEOUT_TICKS(&session);
#else /* ! COAP_Q_BLOCK_SUPPORT */
  const coap_tick_t idle = 8 * COAP_TICKS_PER_SECOND;
#endif /* ! COAP_Q_BLOCK_SUPPORT */
  coap_tick_t tim_rem;
  int scheduled;

  memset(&context, 0, sizeof(context));
  if (all_sent)
    lg_xmit.last_all_sent = deadline - idle;
  else
    lg_xmit.last_sent = deadline - COAP_MAX_TRANSMIT_WAIT_TICKS(&session);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  scheduled = coap_block_check_lg_xmit_timeouts(&session, now, &tim_rem);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(scheduled, remaining != 0);
  if (remaining) {
    CU_ASSERT_PTR_EQUAL(session.lg_xmit, &lg_xmit);
    CU_ASSERT_EQUAL(tim_rem, remaining);
  } else {
    CU_ASSERT_PTR_NULL(session.lg_xmit);
  }
}

static void
t_block_lg_xmit_all_sent_wrap(void) {
  check_lg_xmit_timeout(1, 1, (coap_tick_t)-1, 2);
  check_lg_xmit_timeout(1, 1, 0, 1);
  check_lg_xmit_timeout(1, 1, 1, 0);
  check_lg_xmit_timeout(1, (coap_tick_t)-1, 0, 0);
}

static void
t_block_lg_xmit_partial_wrap(void) {
  /* MAX_TRANSMIT_WAIT with the default session parameters. */
  const coap_tick_t wait = 93 * COAP_TICKS_PER_SECOND;

  check_lg_xmit_timeout(0, 1, (coap_tick_t)-1, 2);
  check_lg_xmit_timeout(0, (coap_tick_t)-1, 0, 0);
  check_lg_xmit_timeout(0, wait, (coap_tick_t)-1, wait + 1);
  check_lg_xmit_timeout(0, wait, 0, wait);
  check_lg_xmit_timeout(0, wait, wait, 0);
}

#if COAP_Q_BLOCK_SUPPORT
static void
check_qblock_xmit(int (*check)(coap_session_t *, coap_tick_t, coap_tick_t *),
                  coap_tick_t last_payload, coap_tick_t last_all_sent,
                  coap_tick_t now, coap_tick_t remaining) {
  coap_pdu_t sent_pdu = { .type = COAP_MESSAGE_NON };
  coap_lg_xmit_data_t data_info = { .length = 64 };
  coap_lg_xmit_t lg_xmit = {
    .last_block = -1,
    .data_info = &data_info,
    .sent_pdu = &sent_pdu,
    .last_payload = last_payload,
    .last_all_sent = last_all_sent,
    .non_timeout_random_ticks = 2 * COAP_TICKS_PER_SECOND,
    .send_blocks = { .used = 1 },
    .ref = 1
  };
  coap_session_t session = {
    .lg_xmit = &lg_xmit,
    .non_timeout = COAP_DEFAULT_NON_TIMEOUT,
    .is_rate_limiting = 1
  };
  coap_tick_t tim_rem;
  int scheduled;

  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  scheduled = check(&session, now, &tim_rem);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(scheduled, remaining != 0);
  if (remaining) {
    CU_ASSERT_PTR_EQUAL(session.lg_xmit, &lg_xmit);
    CU_ASSERT_EQUAL(tim_rem, remaining);
  } else {
    CU_ASSERT_PTR_NULL(session.lg_xmit);
  }
}

static void
t_block_qblock_xmit_wrap(void) {
  const coap_tick_t non_timeout = 2 * COAP_TICKS_PER_SECOND;

  /* Q-Block1: MAX_PAYLOADS pacing across wrap and at startup. */
  check_qblock_xmit(coap_block_check_q_block1_xmit, 0 - non_timeout, 0, 0,
                    non_timeout);
  check_qblock_xmit(coap_block_check_q_block1_xmit, 1 - non_timeout, 0, 0, 1);
  check_qblock_xmit(coap_block_check_q_block1_xmit, 1, 0, 1, non_timeout);
  /* Q-Block1: all-sent expiry across wrap. */
  check_qblock_xmit(coap_block_check_q_block1_xmit, 0, 1 - 8 * non_timeout,
                    (coap_tick_t)-1, 2);
  check_qblock_xmit(coap_block_check_q_block1_xmit, 0,
                    (coap_tick_t)-1 - 8 * non_timeout, 0, 0);
#if COAP_SERVER_SUPPORT
  /* Q-Block2: MAX_PAYLOADS pacing across wrap and at startup. */
  check_qblock_xmit(coap_block_check_q_block2_xmit, 0 - non_timeout, 0, 0,
                    non_timeout);
  check_qblock_xmit(coap_block_check_q_block2_xmit, 1 - non_timeout, 0, 0, 1);
  check_qblock_xmit(coap_block_check_q_block2_xmit, 1, 0, 1, non_timeout);
  /* Q-Block2: all-sent expiry across wrap. */
  check_qblock_xmit(coap_block_check_q_block2_xmit, 0, 1 - 4 * non_timeout,
                    (coap_tick_t)-1, 2);
  check_qblock_xmit(coap_block_check_q_block2_xmit, 0,
                    (coap_tick_t)-1 - 4 * non_timeout, 0, 0);
#endif /* COAP_SERVER_SUPPORT */
}
#endif /* COAP_Q_BLOCK_SUPPORT */

#if COAP_Q_BLOCK_SUPPORT
static void
check_qblock2_missing(coap_tick_t deadline, coap_tick_t now,
                      coap_tick_t remaining) {
  coap_lg_crcv_t lg_crcv = {
    .observe_set = 1,
    .last_type = COAP_MESSAGE_NON,
    .block_option = COAP_OPTION_Q_BLOCK2,
    .rec_blocks = { .used = 1 },
    .ref = 1
  };
  coap_session_t session = {
    .proto = COAP_PROTO_UDP,
    .lg_crcv = &lg_crcv,
    .max_payloads = COAP_DEFAULT_MAX_PAYLOADS,
    .non_max_retransmit = COAP_DEFAULT_NON_MAX_RETRANSMIT,
    .non_receive_timeout = COAP_DEFAULT_NON_RECEIVE_TIMEOUT
  };
  coap_tick_t tim_rem;
  int scheduled;

  lg_crcv.rec_blocks.last_seen = deadline - COAP_NON_RECEIVE_TIMEOUT_TICKS(&session);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  scheduled = coap_block_check_lg_crcv_timeouts(&session, now, &tim_rem);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(lg_crcv.rec_blocks.retry, remaining == 0);
  CU_ASSERT_EQUAL(scheduled, remaining != 0);
  if (remaining)
    CU_ASSERT_EQUAL(tim_rem, remaining);
}

#if COAP_SERVER_SUPPORT
static void
check_qblock1_missing(coap_tick_t deadline, coap_tick_t now,
                      coap_tick_t remaining) {
  coap_context_t context;
  coap_lg_srcv_t lg_srcv = {
    .block_option = COAP_OPTION_Q_BLOCK1,
    .total_len = 16,
    .rec_blocks = { .used = 1 },
    .ref = 1
  };
  coap_session_t session = {
    .proto = COAP_PROTO_UDP,
    .context = &context,
    .lg_srcv = &lg_srcv,
    .ack_timeout = COAP_DEFAULT_ACK_TIMEOUT,
    .ack_random_factor = COAP_DEFAULT_ACK_RANDOM_FACTOR,
    .max_retransmit = COAP_DEFAULT_MAX_RETRANSMIT,
    .max_payloads = COAP_DEFAULT_MAX_PAYLOADS,
    .non_max_retransmit = COAP_DEFAULT_NON_MAX_RETRANSMIT,
    .non_receive_timeout = COAP_DEFAULT_NON_RECEIVE_TIMEOUT
  };
  coap_tick_t tim_rem;
  int scheduled;

  memset(&context, 0, sizeof(context));
  lg_srcv.rec_blocks.last_seen = deadline - COAP_NON_RECEIVE_TIMEOUT_TICKS(&session);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  scheduled = coap_block_check_lg_srcv_timeouts(&session, now, &tim_rem);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(scheduled, remaining != 0);
  if (remaining) {
    CU_ASSERT_PTR_EQUAL(session.lg_srcv, &lg_srcv);
    CU_ASSERT_EQUAL(tim_rem, remaining);
  } else {
    /* Its only payload set was already requested, so the body is dropped. */
    CU_ASSERT_PTR_NULL(session.lg_srcv);
  }
}
#endif /* COAP_SERVER_SUPPORT */

static void
t_block_qblock_missing_wrap(void) {
  check_qblock2_missing(1, (coap_tick_t)-1, 2);
  check_qblock2_missing(1, 0, 1);
  check_qblock2_missing((coap_tick_t)-1, 0, 0);
#if COAP_SERVER_SUPPORT
  check_qblock1_missing(1, (coap_tick_t)-1, 2);
  check_qblock1_missing(1, 0, 1);
  check_qblock1_missing((coap_tick_t)-1, 0, 0);
#endif /* COAP_SERVER_SUPPORT */
}
#endif /* COAP_Q_BLOCK_SUPPORT */

CU_pSuite
t_init_block_tests(void) {
  CU_pSuite suite;

  suite = CU_add_suite("block", NULL, NULL);
  if (!suite) {                        /* signal error */
    fprintf(stderr, "W: cannot add block test suite (%s)\n",
            CU_get_error_msg());

    return NULL;
  }

#define BLOCK_TEST(s,t)                                                \
  if (!CU_ADD_TEST(s,t)) {                                              \
    fprintf(stderr, "W: cannot add block test (%s)\n",                \
            CU_get_error_msg());                                      \
  }

#if COAP_Q_BLOCK_SUPPORT
  BLOCK_TEST(suite, t_block_qblock2_size2);
  BLOCK_TEST(suite, t_block_qblock2_szx_change);
  BLOCK_TEST(suite, t_block_qblock_xmit_wrap);
  BLOCK_TEST(suite, t_block_qblock_missing_wrap);
#endif /* COAP_Q_BLOCK_SUPPORT */
  BLOCK_TEST(suite, t_block_build_body_total_change);
  BLOCK_TEST(suite, t_block2_deadline_after_wrap);
  BLOCK_TEST(suite, t_block2_deadline_before_wrap);
  BLOCK_TEST(suite, t_block2_last_used_at_wrap);
  BLOCK_TEST(suite, t_block2_updated_after_io_sample);
  BLOCK_TEST(suite, t_block_lg_xmit_all_sent_wrap);
  BLOCK_TEST(suite, t_block_lg_xmit_partial_wrap);
#if COAP_SERVER_SUPPORT
  BLOCK_TEST(suite, t_block1_deadline_at_wrap);
  BLOCK_TEST(suite, t_block1_last_used_at_wrap);
  BLOCK_TEST(suite, t_block1_missing_block_timeout);
  BLOCK_TEST(suite, t_block_response_etag);
  BLOCK_TEST(suite, t_block2_late_size_change);
  BLOCK_TEST(suite, t_block_restart_body);
  BLOCK_TEST(suite, t_block_restart_large_fetch);
#if COAP_OSCORE_SUPPORT
  BLOCK_TEST(suite, t_block_held_request);
#endif /* COAP_OSCORE_SUPPORT */
  BLOCK_TEST(suite, t_block_echo_get_func);
  BLOCK_TEST(suite, t_block_cancel_observe_get_func);
  BLOCK_TEST(suite, t_block_cancel_observe_unknown);
  BLOCK_TEST(suite, t_block_large_app_block_num);
#if !COAP_DISABLE_TCP && COAP_IPV4_SUPPORT
  BLOCK_TEST(suite, t_block_bert_callback_put);
#endif /* ! COAP_DISABLE_TCP && COAP_IPV4_SUPPORT */
#if COAP_IPV4_SUPPORT
  BLOCK_TEST(suite, t_block_upa_client_fallback);
#endif /* COAP_IPV4_SUPPORT */
  BLOCK_TEST(suite, t_block_block1_size1);
  BLOCK_TEST(suite, t_block_block1_after_last);
  BLOCK_TEST(suite, t_block_block1_szx_downshift);
  BLOCK_TEST(suite, t_block_block1_szx_downshift_late_copy);
  BLOCK_TEST(suite, t_block_block1_szx_gap);
  BLOCK_TEST(suite, t_block_block1_restart_and_late_copy);
  BLOCK_TEST(suite, t_block_block1_other_request);
  BLOCK_TEST(suite, t_block_block1_other_method);
  BLOCK_TEST(suite, t_block_block1_smaller_than_max);
  BLOCK_TEST(suite, t_block_block1_szx_change_mid_body);
#if COAP_Q_BLOCK_SUPPORT
  BLOCK_TEST(suite, t_block_qblock2_out_of_order);
#endif /* COAP_Q_BLOCK_SUPPORT */
#endif /* COAP_SERVER_SUPPORT */

  return suite;
}
#endif /* COAP_CLIENT_SUPPORT */
