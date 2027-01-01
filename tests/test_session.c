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
#include "test_session.h"

#if COAP_CLIENT_SUPPORT
#include <stdio.h>

/* The error threshold for timeout calculations. The precision of
 * coap_calc_timeout() is assumed to be sufficient if the resulting
 * value deviates at most FP_ERR_THRESHOLD percent from the value that
 * was calculated with double precision floating point arithmetic
 * instead of fixed point integers.
 */
#define FP_ERR_THRESHOLD (1.0)

/* The maximum number of bits for fixed point integer representation.
 * This number must be identical to the definition of MAX_BITS in
 * coap_net.c
 */
#define MAX_BITS 8

#define ReturnIf_CU_ASSERT_PTR_NOT_NULL(value) \
  CU_ASSERT_PTR_NOT_NULL(value); \
  if ((void*)value == NULL) return;

static coap_context_t *ctx; /* Holds the coap context for most tests */
static coap_session_t *session; /* Holds a reference-counted session object */

#if COAP_SERVER_SUPPORT && COAP_WITH_OBSERVE_PERSIST && defined(HAVE_UNISTD_H) && !defined(_WIN32)
#include <unistd.h>

static int
persist_save_resource(coap_context_t *context, uint8_t uri_path) {
  uint8_t put[] = { 0x40, COAP_REQUEST_CODE_PUT, 0, 1, 0xb1, uri_path };
  coap_bin_const_t packet = { sizeof(put), put };
  coap_str_const_t name = { 1, &uri_path };
  coap_session_t *s = coap_new_client_session(context, NULL, coap_session_get_addr_remote(session),
                                              COAP_PROTO_UDP);
  int saved;

  CU_ASSERT_PTR_NOT_NULL(s);
  if (!s)
    return 0;
  saved = context->dyn_resource_added_cb(s, &name, &packet, NULL);
  coap_session_release(s);
  return saved;
}

static coap_resource_t *
persist_create_resource(coap_session_t *s, const coap_pdu_t *request) {
  coap_string_t *path = coap_get_uri_path(request);
  coap_resource_t *resource;

  if (!path)
    return NULL;
  resource = coap_resource_init((coap_str_const_t *)path, 0);
  coap_delete_string(path);
  if (resource) {
    coap_resource_set_get_observable(resource, 1);
    coap_add_resource(coap_session_get_context(s), resource);
  }
  return resource;
}

static void
t_persist_dynamic_resources(void) {
  char dir[] = "/tmp/libcoap-persist-XXXXXX";
  char path[sizeof(dir) + sizeof("/resources")];

  CU_ASSERT_PTR_NOT_NULL_FATAL(mkdtemp(dir));
  snprintf(path, sizeof(path), "%s/resources", dir);
  for (int pass = 0; pass < 3; pass++) {
    coap_context_t *context = coap_new_context(NULL);
    CU_ASSERT_PTR_NOT_NULL(context);
    if (!context)
      break;
    coap_register_dynamic_resource_handler(context, persist_create_resource, 3);
    if (!coap_persist_startup(context, path, NULL, NULL, 1)) {
      CU_FAIL("cannot start persistence");
    } else if (pass == 0) {
      CU_ASSERT(persist_save_resource(context, 'a'));
      CU_ASSERT(persist_save_resource(context, 'b'));
      CU_ASSERT(persist_save_resource(context, 'c'));
    } else {
      coap_resource_t *b = coap_get_resource_from_uri_path(context, coap_make_str_const("b"));
      CU_ASSERT_PTR_NOT_NULL(coap_get_resource_from_uri_path(context, coap_make_str_const("a")));
      CU_ASSERT_PTR_NOT_NULL(coap_get_resource_from_uri_path(context, coap_make_str_const("c")));
      if (pass == 1) {
        CU_ASSERT_PTR_NOT_NULL(b);
        if (b)
          CU_ASSERT(coap_delete_resource(context, b));
      } else {
        CU_ASSERT_PTR_NULL(b);
      }
    }
    coap_persist_stop(context);
    coap_free_context(context);
  }
  remove(path);
  rmdir(dir);
}

static void
t_persist_incomplete_resource_record(void) {
  char path[] = "/tmp/libcoap-record-XXXXXX";
  uint8_t contents[2];
  coap_context_t *context;
  FILE *fp;
  int fd = mkstemp(path);

  CU_ASSERT_FATAL(fd >= 0);
  CU_ASSERT(write(fd, "x", 1) == 1);
  close(fd);
  context = coap_new_context(NULL);
  CU_ASSERT_PTR_NOT_NULL(context);
  if (context) {
    if (coap_persist_startup(context, path, NULL, NULL, 1)) {
      CU_ASSERT(!persist_save_resource(context, 'a'));
    } else {
      CU_FAIL("cannot start persistence");
    }
    coap_persist_stop(context);
    coap_free_context(context);
  }
  fp = fopen(path, "rb");
  CU_ASSERT_PTR_NOT_NULL(fp);
  if (fp) {
    CU_ASSERT(fread(contents, 1, sizeof(contents), fp) == 1 && contents[0] == 'x');
    CU_ASSERT(feof(fp) && !ferror(fp));
    fclose(fp);
  }
  remove(path);
}
#endif

static void
t_session_repeated_elective_options(void) {
  /* Three Content-Format options, then Max-Age and a payload. */
  const uint8_t data[] = {
    0x40, 0x01, 0x12, 0x34, 0xc1, 0x00, 0x01, 0x32,
    0x01, 0x3c, 0x21, 0x0a, 0xff, 'b', 'o', 'd', 'y'
  };
  coap_pdu_t *request = coap_pdu_init(0, 0, 0, sizeof(data));
  coap_opt_filter_t unknown;
  coap_opt_iterator_t iter;
  coap_opt_t *option;
  size_t length;
  const uint8_t *body;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  CU_ASSERT(coap_pdu_parse(COAP_PROTO_UDP, data, sizeof(data), request));
  coap_option_filter_clear(&unknown);
  CU_ASSERT(coap_option_check_critical(session, request, &unknown,
                                       COAP_CRIT_NOT_PROXY));
  CU_ASSERT(coap_option_filter_get(&unknown, COAP_OPTION_CONTENT_FORMAT) == 0);
  coap_option_iterator_init(request, &iter, COAP_OPT_ALL);
  option = coap_option_next(&iter);
  CU_ASSERT_PTR_NOT_NULL_FATAL(option);
  CU_ASSERT(iter.number == COAP_OPTION_CONTENT_FORMAT);
  CU_ASSERT(coap_opt_length(option) == 1);
  CU_ASSERT(coap_opt_value(option)[0] == 0);
  option = coap_option_next(&iter);
  CU_ASSERT_PTR_NOT_NULL_FATAL(option);
  CU_ASSERT(iter.number == COAP_OPTION_MAXAGE);
  CU_ASSERT(coap_opt_value(option)[0] == 10);
  CU_ASSERT_PTR_NULL(coap_option_next(&iter));
  CU_ASSERT(coap_get_data(request, &length, &body));
  CU_ASSERT(length == 4);
  CU_ASSERT(memcmp(body, "body", 4) == 0);
  /* Rechecking must not remove the retained first occurrence. */
  CU_ASSERT(coap_option_check_critical(session, request, &unknown,
                                       COAP_CRIT_NOT_PROXY));
  coap_delete_pdu(request);
}

static void
t_session_repeated_critical_options(void) {
  /* Two Accept options must still be rejected. */
  const uint8_t data[] = {
    0x40, 0x01, 0x12, 0x34, 0xd1, 0x04, 0x00, 0x01, 0x32
  };
  coap_pdu_t *request = coap_pdu_init(0, 0, 0, sizeof(data));
  coap_opt_filter_t unknown;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
  CU_ASSERT(coap_pdu_parse(COAP_PROTO_UDP, data, sizeof(data), request));
  coap_option_filter_clear(&unknown);
  CU_ASSERT(!coap_option_check_critical(session, request, &unknown,
                                        COAP_CRIT_NOT_PROXY));
  CU_ASSERT(coap_option_filter_get(&unknown, COAP_OPTION_ACCEPT) > 0);
  coap_delete_pdu(request);
}

static unsigned int t_error_responses;

static ssize_t
t_count_bad_option(coap_session_t *s COAP_UNUSED, const uint8_t *data, size_t len) {
  if (len > 1 && data[1] == COAP_RESPONSE_CODE(402))
    t_error_responses++;
  return (ssize_t)len;
}

static void
t_session_unknown_critical_option(void) {
  /* A NON request with option 101 is only answered if it is unicast. */
  const uint8_t data[] = { 0x51, 0x01, 0x12, 0x34, 0xab, 0xd1, 0x58, 0x00 };
  int mcast;

  for (mcast = 0; mcast < 2; mcast++) {
    coap_pdu_t *request = coap_pdu_init(0, 0, 0, sizeof(data));
    coap_session_t s;

    ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
    CU_ASSERT(coap_pdu_parse(COAP_PROTO_UDP, data, sizeof(data), request));
    memset(&s, 0, sizeof(s));
    s.context = ctx;
    s.proto = COAP_PROTO_UDP;
    s.state = COAP_SESSION_STATE_ESTABLISHED;
    s.mtu = COAP_DEFAULT_MTU;
    s.sock.lfunc[COAP_LAYER_SESSION].l_write = t_count_bad_option;
    coap_address_init(&s.addr_info.local);
    s.addr_info.local.size = sizeof(struct sockaddr_in6);
    s.addr_info.local.addr.sin6.sin6_family = AF_INET6;
    s.addr_info.local.addr.sin6.sin6_addr = in6addr_loopback;
    if (mcast) {
      s.addr_info.local.addr.sin6.sin6_addr.s6_addr[0] = 0xff;
      s.addr_info.local.addr.sin6.sin6_addr.s6_addr[1] = 0x02;
    }
    t_error_responses = 0;

    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_dispatch(ctx, &s, request);
    coap_lock_unlock();
    CU_ASSERT_EQUAL(t_error_responses, mcast ? 0 : 1);
    coap_delete_pdu(request);
  }
}

static coap_session_t *
t_setup_session(coap_context_t *l_ctx, coap_proto_t proto, uint16_t port) {
  coap_address_t addr;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(port);
#if !COAP_DISABLE_TCP && COAP_SERVER_SUPPORT
  if (COAP_PROTO_RELIABLE(proto) && !coap_new_endpoint(l_ctx, &addr, proto))
    return NULL;
#endif /* ! COAP_DISABLE_TCP && COAP_SERVER_SUPPORT */
  return coap_new_client_session(l_ctx, NULL, &addr, proto);
}

static int
t_first_response_pending(coap_tick_t first_tx, coap_tick_t now) {
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_session_t *s = l_ctx ? t_setup_session(l_ctx, COAP_PROTO_UDP, 20014) : NULL;
  unsigned int num_sockets;
  int pending = -1;

  CU_ASSERT_PTR_NOT_NULL(s);
  if (s) {
    s->doing_first = 1;
    s->doing_first_timeout = first_tx;
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, now);
    coap_lock_unlock();
    pending = s->doing_first;
  }
  coap_free_context(l_ctx);
  return pending;
}

#if !COAP_DISABLE_TCP && COAP_SERVER_SUPPORT
static unsigned int
t_csm_wait_ms(coap_tick_t csm_tx, coap_tick_t now) {
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_session_t *s = l_ctx ? t_setup_session(l_ctx, COAP_PROTO_TCP, 20015) : NULL;
  unsigned int num_sockets;
  unsigned int wait_ms = 0;

  CU_ASSERT_PTR_NOT_NULL(s);
  if (s) {
    coap_context_set_csm_timeout_ms(l_ctx, 10000);
    s->state = COAP_SESSION_STATE_CSM;
    s->csm_tx = csm_tx;
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    wait_ms = coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, now);
    coap_lock_unlock();
  }
  coap_free_context(l_ctx);
  return wait_ms;
}
#endif /* ! COAP_DISABLE_TCP && COAP_SERVER_SUPPORT */

static void
t_session_setup_timeout_wrap(void) {
  const coap_tick_t before_wrap = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  const coap_tick_t after_wrap = COAP_TICKS_PER_SECOND / 2;

  CU_ASSERT(t_first_response_pending(before_wrap, before_wrap + after_wrap) == 1);
  CU_ASSERT(t_first_response_pending(before_wrap - 5 * COAP_TICKS_PER_SECOND, after_wrap) == 0);
#if !COAP_DISABLE_TCP && COAP_SERVER_SUPPORT
  CU_ASSERT(t_csm_wait_ms(before_wrap, before_wrap + after_wrap) == 9500);
  CU_ASSERT(t_csm_wait_ms(before_wrap - 10 * COAP_TICKS_PER_SECOND, after_wrap) == 1);
#endif /* ! COAP_DISABLE_TCP && COAP_SERVER_SUPPORT */
}

static void
t_session_first_timeout(void) {
  const coap_tick_t before_wrap = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  const coap_tick_t max_tick_secs =
      (((coap_tick_t)~(coap_tick_t)0) >> 1) / COAP_TICKS_PER_SECOND;
  const unsigned int expected_max = max_tick_secs < COAP_MAX_FIRST_TIMEOUT ?
                                    (unsigned int)max_tick_secs :
                                    (unsigned int)COAP_MAX_FIRST_TIMEOUT;
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_session_t *s = l_ctx ? t_setup_session(l_ctx, COAP_PROTO_UDP, 20024) : NULL;
  unsigned int num_sockets;
  unsigned int wait_ms;
  coap_tick_t start;
  coap_tick_t end;

  CU_ASSERT_PTR_NOT_NULL(s);
  if (s) {
    CU_ASSERT(coap_context_get_first_timeout(l_ctx) == COAP_DEFAULT_FIRST_TIMEOUT);
    coap_context_set_first_timeout(l_ctx, 10);
    CU_ASSERT(coap_context_get_first_timeout(l_ctx) == 10);
    coap_context_set_first_timeout(l_ctx, 0);
    CU_ASSERT(coap_context_get_first_timeout(l_ctx) == COAP_DEFAULT_FIRST_TIMEOUT);
    coap_context_set_first_timeout(l_ctx, UINT_MAX);
    CU_ASSERT(coap_context_get_first_timeout(l_ctx) == expected_max);

    /* Clamped maximum still expires cleanly across tick wrap */
    s->doing_first = 1;
    s->doing_first_timeout = before_wrap;
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets,
                           before_wrap + COAP_FIRST_TIMEOUT_TICKS(s) - 1);
    CU_ASSERT(s->doing_first == 1);
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets,
                           before_wrap + COAP_FIRST_TIMEOUT_TICKS(s));
    CU_ASSERT(s->doing_first == 0);
    CU_ASSERT(s->doing_first_timeout == 0);
    coap_lock_unlock();

    /* Custom first_timeout > 5s is honored by coap_io_prepare_io_lkd() */
    coap_context_set_first_timeout(l_ctx, 10);
    s->doing_first = 1;
    s->doing_first_timeout = before_wrap;
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    wait_ms = coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets,
                                     before_wrap + 5 * COAP_TICKS_PER_SECOND);
    CU_ASSERT(s->doing_first == 1);
    CU_ASSERT(wait_ms == 5000);
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets,
                           before_wrap + 10 * COAP_TICKS_PER_SECOND - 1);
    CU_ASSERT(s->doing_first == 1);
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets,
                           before_wrap + 10 * COAP_TICKS_PER_SECOND);
    CU_ASSERT(s->doing_first == 0);
    CU_ASSERT(s->doing_first_timeout == 0);
    coap_lock_unlock();

    /* coap_client_delay_first() honors configured first_timeout */
    coap_context_set_first_timeout(l_ctx, 1);
    s->doing_first = 1;
    s->doing_first_timeout = 0;
    coap_ticks(&start);
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    CU_ASSERT(coap_client_delay_first(s) == 1);
    coap_lock_unlock();
    coap_ticks(&end);
    CU_ASSERT(s->doing_first == 0);
    CU_ASSERT(s->doing_first_timeout == 0);
    CU_ASSERT((end - start) >= COAP_TICKS_PER_SECOND - COAP_TICKS_PER_SECOND / 10);
    CU_ASSERT((end - start) < 4 * COAP_TICKS_PER_SECOND);
  }
  coap_free_context(l_ctx);
}

static unsigned int reconnects_started;

static int
t_reconnect_event(coap_session_t *s COAP_UNUSED, const coap_event_t event) {
  if (event == COAP_EVENT_RECONNECT_STARTED)
    reconnects_started++;
  return 0;
}

static unsigned int
t_reconnects_started(coap_tick_t last_rx_tx, coap_tick_t now) {
  coap_context_t *l_ctx;
  coap_session_t *s;
  coap_address_t addr;
  unsigned int num_sockets;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20013);

  reconnects_started = 0;
  l_ctx = coap_new_context(NULL);
  CU_ASSERT_PTR_NOT_NULL(l_ctx);
  if (!l_ctx)
    return 0;
  coap_context_set_session_reconnect_time(l_ctx, 10);
  coap_register_event_handler(l_ctx, t_reconnect_event);
  s = coap_new_client_session(l_ctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(s);
  if (s) {
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    coap_session_failed(s);
    s->last_rx_tx = last_rx_tx;
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, now);
    coap_lock_unlock();
  }
  coap_free_context(l_ctx);
  return reconnects_started;
}

static void
t_session_reconnect_wrap(void) {
  const coap_tick_t reconnect = 10 * COAP_TICKS_PER_SECOND;
  const coap_tick_t before_wrap = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  const coap_tick_t after_wrap = COAP_TICKS_PER_SECOND / 2;

  CU_ASSERT(t_reconnects_started(before_wrap, before_wrap + after_wrap) == 0);
  CU_ASSERT(t_reconnects_started(before_wrap - reconnect, after_wrap) == 1);
}

static void
t_io_next_timeout_wrap(void) {
  const coap_tick_t before_wrap = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_tick_t now;
#ifndef COAP_EPOLL_SUPPORT
  coap_fd_t rfds[1];
  coap_fd_t wfds[1];
  unsigned int nhr = 0;
  unsigned int nhw = 0;
  unsigned int rem_ms = 0;
#endif /* ! COAP_EPOLL_SUPPORT */

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  l_ctx->next_timeout = before_wrap;
  coap_update_io_timer(l_ctx, 5 * COAP_TICKS_PER_SECOND);
  CU_ASSERT_EQUAL(l_ctx->next_timeout, before_wrap);

  coap_ticks(&now);
  l_ctx->next_timeout = now + 10 * COAP_TICKS_PER_SECOND;
  coap_update_io_timer(l_ctx, 2 * COAP_TICKS_PER_SECOND);
  CU_ASSERT(coap_ticks_lt(l_ctx->next_timeout, now + 10 * COAP_TICKS_PER_SECOND));

#ifndef COAP_EPOLL_SUPPORT
  l_ctx->next_timeout = before_wrap;
  CU_ASSERT_EQUAL(coap_io_get_fds_lkd(l_ctx, rfds, &nhr, 1, wfds, &nhw, 1, &rem_ms), 1);
  CU_ASSERT_EQUAL(rem_ms, 0);

  coap_ticks(&now);
  l_ctx->next_timeout = now + COAP_MAX_DELAY_TICKS;
  nhr = 0;
  nhw = 0;
  CU_ASSERT_EQUAL(coap_io_get_fds_lkd(l_ctx, rfds, &nhr, 1, wfds, &nhw, 1, &rem_ms), 1);
  CU_ASSERT(rem_ms >= (COAP_MAX_DELAY_TICKS / COAP_TICKS_PER_SECOND - 5) * 1000);
#endif /* ! COAP_EPOLL_SUPPORT */
  coap_lock_unlock();
  coap_free_context(l_ctx);
}

COAP_STATIC_INLINE int
fpeq(const coap_fixed_point_t a, const coap_fixed_point_t b) {
  return (a.integer_part == b.integer_part) &&
         (a.fractional_part == b.fractional_part);
}

#if COAP_SERVER_SUPPORT && COAP_ASYNC_SUPPORT
static coap_async_t *
t_register_pending(coap_session_t *s, uint8_t token) {
  coap_pdu_t *request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1, 16);
  coap_async_t *pending = NULL;

  CU_ASSERT_PTR_NOT_NULL(request);
  if (request) {
    if (coap_add_token(request, 1, &token))
      pending = coap_register_async(s, request, 0);
    coap_delete_pdu(request);
  }
  return pending;
}

static void
t_async_limits(void) {
  coap_context_t *context = coap_new_context(NULL);
  coap_session_t *a, *b;
  coap_async_t *first, *second;
  const coap_address_t *addr = coap_session_get_addr_remote(session);

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(context);
  CU_ASSERT_EQUAL(context->max_async, COAP_ASYNC_MAX_CONTEXT);
  CU_ASSERT_EQUAL(context->max_async_per_session, COAP_ASYNC_MAX_SESSION);
  a = coap_new_client_session(context, NULL, addr, COAP_PROTO_UDP);
  b = coap_new_client_session(context, NULL, addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(a);
  CU_ASSERT_PTR_NOT_NULL(b);
  if (a && b) {
    coap_context_set_async_limits(context, 0, 1);
    first = t_register_pending(a, 1);
    CU_ASSERT_PTR_NOT_NULL(first);
    CU_ASSERT_PTR_NULL(t_register_pending(a, 2));
    second = t_register_pending(b, 1);
    CU_ASSERT_PTR_NOT_NULL(second);

    /* Lower the context limit while both sessions have pending work. */
    coap_context_set_async_limits(context, 1, 0);
    CU_ASSERT_PTR_NULL(t_register_pending(b, 2));
    if (first)
      coap_free_async(a, first);
    CU_ASSERT_PTR_NULL(t_register_pending(b, 2));
    if (second)
      coap_free_async(b, second);
    first = t_register_pending(a, 2);
    CU_ASSERT_PTR_NOT_NULL(first);

    coap_context_set_async_limits(context, 0, 0);
    CU_ASSERT_PTR_NOT_NULL(t_register_pending(a, 3));
  }
  if (a)
    coap_session_release(a);
  if (b)
    coap_session_release(b);
  coap_free_context(context);
}

static int
t_check_async_at(coap_context_t *context, coap_tick_t now, coap_tick_t *tim_rem) {
  int pending;

  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  pending = coap_check_async(context, now, tim_rem);
  coap_lock_unlock();
  return pending;
}

/* The time to wait is for the async that is due first, in any order. */
static void
t_async_next_due(void) {
  static const coap_tick_t delays[][2] = {
    { 60 * COAP_TICKS_PER_SECOND, COAP_TICKS_PER_SECOND },
    { COAP_TICKS_PER_SECOND, 60 * COAP_TICKS_PER_SECOND }
  };
  coap_context_t *context = coap_new_context(NULL);
  coap_session_t *s;
  coap_async_t *first, *second;
  coap_tick_t tim_rem;
  size_t i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(context);
  coap_context_set_async_limits(context, 2, 2);
  s = coap_new_client_session(context, NULL, coap_session_get_addr_remote(session),
                              COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(s);
  first = s ? t_register_pending(s, 1) : NULL;
  second = s ? t_register_pending(s, 2) : NULL;
  CU_ASSERT(first && second);
  if (first && second) {
    for (i = 0; i < 2; i++) {
      first->delay = delays[i][0];
      second->delay = delays[i][1];
      tim_rem = 0;
      CU_ASSERT(t_check_async_at(context, 0, &tim_rem));
      CU_ASSERT_EQUAL(tim_rem, COAP_TICKS_PER_SECOND);
    }
  }
  if (s)
    coap_session_release(s);
  coap_free_context(context);
}

static void
t_async_delay_wrap(void) {
  coap_context_t *context = coap_new_context(NULL);
  coap_session_t *s;
  coap_async_t *async;
  coap_tick_t tim_rem = 0;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(context);
  s = coap_new_client_session(context, NULL, coap_session_get_addr_remote(session),
                              COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(s);
  async = s ? t_register_pending(s, 1) : NULL;
  CU_ASSERT_PTR_NOT_NULL(async);
  if (async) {
    async->delay = COAP_TICKS_PER_SECOND;
    CU_ASSERT(t_check_async_at(context, (coap_tick_t)0 - COAP_TICKS_PER_SECOND, &tim_rem));
    CU_ASSERT_EQUAL(tim_rem, 2 * COAP_TICKS_PER_SECOND);
    CU_ASSERT_PTR_NOT_NULL(context->async_state);
  }
  if (context->async_state) {
    context->async_state->delay = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
    CU_ASSERT(!t_check_async_at(context, COAP_TICKS_PER_SECOND, &tim_rem));
    CU_ASSERT_PTR_NULL(context->async_state);
  }
  if (s)
    coap_session_release(s);
  coap_free_context(context);
}

static void
t_async_delay_tick0(void) {
  coap_context_t *context = coap_new_context(NULL);
  coap_session_t *s;
  coap_async_t *async;
  coap_tick_t now;
  int i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(context);
  s = coap_new_client_session(context, NULL, coap_session_get_addr_remote(session),
                              COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(s);
  async = s ? t_register_pending(s, 1) : NULL;
  CU_ASSERT_PTR_NOT_NULL(async);
  /* The sum of tick and delay is 0 unless the tick changes in between */
  for (i = 0; async && i < 100; i++) {
    coap_ticks(&now);
    coap_async_set_delay(async, (coap_tick_t)0 - now);
    CU_ASSERT_NOT_EQUAL(async->delay, 0);
  }
  if (s)
    coap_session_release(s);
  coap_free_context(context);
}

static unsigned int async_repeat_runs;

static void
async_repeat_handler(coap_resource_t *resource COAP_UNUSED,
                     coap_session_t *s,
                     const coap_pdu_t *request,
                     const coap_string_t *query COAP_UNUSED,
                     coap_pdu_t *response) {
  if (coap_find_async(s, coap_pdu_get_token(request))) {
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
    return;
  }
  async_repeat_runs++;
  coap_register_async(s, request, 0);
}

static void
t_async_repeat_request(void) {
  static const uint8_t token = 1;
  coap_context_t *context = coap_new_context(NULL);
  coap_resource_t *resource;
  coap_session_t *s = NULL;
  coap_pdu_t *request = NULL;
  coap_async_t *async;
  coap_tick_t now;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(context);
  resource = coap_resource_init(coap_make_str_const("async"), 0);
  CU_ASSERT_PTR_NOT_NULL(resource);
  if (!resource)
    goto done;
  coap_register_request_handler(resource, COAP_REQUEST_GET, async_repeat_handler);
  coap_add_resource(context, resource);
  s = coap_new_client_session(context, NULL, coap_session_get_addr_remote(session),
                              COAP_PROTO_UDP);
  request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 0x1234, 32);
  CU_ASSERT_PTR_NOT_NULL(s);
  CU_ASSERT_PTR_NOT_NULL(request);
  if (!s || !request)
    goto done;
  CU_ASSERT(coap_add_token(request, 1, &token));
  CU_ASSERT(coap_add_option(request, COAP_OPTION_URI_PATH, 5, (const uint8_t *)"async"));
  async_repeat_runs = 0;

  coap_lock_lock(goto done);
  coap_dispatch(context, s, request);
  coap_lock_unlock();
  async = coap_find_async(s, coap_pdu_get_token(request));
  CU_ASSERT_PTR_NOT_NULL(async);
  if (!async)
    goto done;
  coap_async_trigger(async);
  coap_ticks(&now);
  t_check_async_at(context, now, NULL);
  CU_ASSERT_PTR_NULL(coap_find_async(s, coap_pdu_get_token(request)));

  coap_lock_lock(goto done);
  coap_dispatch(context, s, request);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(async_repeat_runs, 1);

done:
  coap_delete_pdu(request);
  if (s)
    coap_session_release(s);
  coap_free_context(context);
}

static coap_address_t observe_expected_local;
static coap_async_t *observe_async;
static unsigned int observe_calls;

static void
observe_address_handler(coap_resource_t *resource COAP_UNUSED,
                        coap_session_t *s,
                        const coap_pdu_t *request,
                        const coap_string_t *query COAP_UNUSED,
                        coap_pdu_t *response) {
  observe_calls++;
  CU_ASSERT(coap_address_equals(&s->addr_info.local, &observe_expected_local));
  observe_async = coap_register_async(s, request, 0);
  CU_ASSERT_PTR_NOT_NULL(observe_async);
  if (observe_async)
    CU_ASSERT(coap_address_equals(&observe_async->local_if, &observe_expected_local));
  coap_pdu_set_type(response, COAP_MESSAGE_NON);
}

static void
t_observe_local_address(void) {
  coap_address_t saved_local;
  coap_address_copy(&saved_local, &session->addr_info.local);
  for (unsigned int non = 0; non < 2; non++) {
    coap_resource_t *resource = coap_resource_init(coap_make_str_const("address-test"), 0);
    coap_pdu_t *request = coap_pdu_init(non ? COAP_MESSAGE_NON : COAP_MESSAGE_CON,
                                        COAP_REQUEST_CODE_GET, 1, 128);
    ReturnIf_CU_ASSERT_PTR_NOT_NULL(resource);
    ReturnIf_CU_ASSERT_PTR_NOT_NULL(request);
    coap_add_token(request, 1, (const uint8_t *)"t");
    coap_add_option(request, COAP_OPTION_OBSERVE, 0, NULL);
    coap_add_option(request, COAP_OPTION_URI_PATH, 12, (const uint8_t *)"address-test");
    coap_resource_set_get_observable(resource, 1);
    coap_register_request_handler(resource, COAP_REQUEST_GET, observe_address_handler);
    coap_add_resource(ctx, resource);
    coap_address_copy(&session->addr_info.local, &saved_local);
    coap_address_copy(&observe_expected_local, &saved_local);
    coap_lock_lock(return);
    coap_subscription_t *obs = coap_add_observer(resource, session, &request->actual_token, request);
    coap_lock_unlock();
    CU_ASSERT_PTR_NOT_NULL(obs);
    if (!obs)
      return;

    for (unsigned int renewal = 0; renewal < 2; renewal++) {
      if (renewal) {
        coap_address_set_port(&observe_expected_local, 12345);
        coap_address_copy(&session->addr_info.local, &observe_expected_local);
        coap_lock_lock(return);
        CU_ASSERT(coap_add_observer(resource, session, &request->actual_token, request) == obs);
        coap_lock_unlock();
      }
      /* Reproduce a multicast packet from the same peer overwriting the session. */
      session->addr_info.local.addr.sin6.sin6_addr = in6addr_any;
      session->addr_info.local.addr.sin6.sin6_addr.s6_addr[0] = 0xff;
      session->addr_info.local.addr.sin6.sin6_addr.s6_addr[1] = 0x02;
      session->addr_info.local.addr.sin6.sin6_addr.s6_addr[15] = 0xfd;
      observe_calls = 0;
      observe_async = NULL;
      coap_resource_notify_observers(resource, NULL);
      coap_check_notify(ctx);
      CU_ASSERT(observe_calls == 1);
      CU_ASSERT_PTR_NOT_NULL(observe_async);
      if (observe_async)
        coap_free_async(session, observe_async);
    }
    coap_delete_pdu(request);
    coap_delete_resource(ctx, resource);
  }
  coap_address_copy(&session->addr_info.local, &saved_local);
}
#endif

#if COAP_SERVER_SUPPORT
static void
notify_fail_handler(coap_resource_t *resource COAP_UNUSED,
                    coap_session_t *s COAP_UNUSED,
                    const coap_pdu_t *request COAP_UNUSED,
                    const coap_string_t *query COAP_UNUSED,
                    coap_pdu_t *response) {
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
  coap_add_data(response, 1, (const uint8_t *)"x");
}

/* A notification that cannot be sent disconnects the session, which removes
 * all of its observers while the list of observers is being walked (the
 * use of a removed observer is reported by ASan or valgrind) */
static void
t_session_notify_send_fail(void) {
  static const char *queries[] = { "a", "b", "c" };
  coap_context_t *nctx;
  coap_session_t *nsession;
  coap_resource_t *r;
  coap_address_t addr;
  coap_subscription_t *s;
  unsigned int count = 0;
  size_t i;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20004);

  nctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(nctx);
  r = coap_resource_init(coap_make_str_const("obs"), 0);
  if (!r) {
    CU_FAIL("no resource");
    coap_free_context(nctx);
    return;
  }
  coap_resource_set_get_observable(r, 1);
  coap_register_request_handler(r, COAP_REQUEST_GET, notify_fail_handler);
  coap_add_resource(nctx, r);
  nsession = coap_new_client_session(nctx, NULL, &addr, COAP_PROTO_UDP);
  if (!nsession) {
    CU_FAIL("no session");
    coap_free_context(nctx);
    return;
  }

  coap_lock_lock(return);
  for (i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
    coap_pdu_t *request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                                        coap_new_message_id_lkd(nsession), 64);
    uint8_t token = (uint8_t)('1' + i);

    CU_ASSERT_PTR_NOT_NULL(request);
    if (!request)
      continue;
    coap_add_token(request, 1, &token);
    coap_add_option(request, COAP_OPTION_OBSERVE, 0, NULL);
    coap_add_option(request, COAP_OPTION_URI_PATH, 3, (const uint8_t *)"obs");
    coap_add_option(request, COAP_OPTION_URI_QUERY, 1,
                    (const uint8_t *)queries[i]);
    CU_ASSERT_PTR_NOT_NULL(coap_add_observer(r, nsession, &request->actual_token,
                                             request));
    coap_delete_pdu_lkd(request);
  }
  /* The second notification fails to be sent */
  coap_debug_set_packet_fail("2");
  coap_resource_notify_observers_lkd(r, COAP_NOT_DELETING_RESOURCE);
  coap_debug_set_packet_fail("0%");
  coap_lock_unlock();

  /* The failed send dropped the session's observers */
  LL_COUNT(r->subscribers, s, count);
  CU_ASSERT(count == 0);
  CU_ASSERT(nsession->ref_subscriptions == 0);

  coap_session_release(nsession);
  coap_free_context(nctx);
}

static unsigned int notify_wait_calls;

static void
notify_wait_handler(coap_resource_t *resource COAP_UNUSED,
                    coap_session_t *s COAP_UNUSED,
                    const coap_pdu_t *request COAP_UNUSED,
                    const coap_string_t *query COAP_UNUSED,
                    coap_pdu_t *response) {
  notify_wait_calls++;
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
}

static void
t_session_notify_block_wait_wrap(void) {
  uint8_t token = 0x4b;
  coap_bin_const_t obs_token = { 1, &token };
  coap_context_t *nctx;
  coap_session_t *nsession = NULL;
  coap_resource_t *r;
  coap_pdu_t *request;
  coap_address_t addr;
  coap_lg_xmit_t lg_xmit;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20018);
  memset(&lg_xmit, 0, sizeof(lg_xmit));
  lg_xmit.ref = 1;

  nctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(nctx);
  r = coap_resource_init(coap_make_str_const("obs"), 0);
  request = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1, 64);
  lg_xmit.sent_pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 2, 0);
  if (r) {
    coap_resource_set_get_observable(r, 1);
    coap_register_request_handler(r, COAP_REQUEST_GET, notify_wait_handler);
    coap_add_resource(nctx, r);
    nsession = coap_new_client_session(nctx, NULL, &addr, COAP_PROTO_UDP);
  }
  if (!nsession || !request || !lg_xmit.sent_pdu) {
    CU_FAIL("setup failed");
    goto done;
  }
  coap_add_token(request, obs_token.length, obs_token.s);
  coap_add_option(request, COAP_OPTION_OBSERVE, 0, NULL);
  coap_add_option(request, COAP_OPTION_URI_PATH, 3, (const uint8_t *)"obs");

  coap_lock_lock(goto done);
  CU_ASSERT_PTR_NOT_NULL(coap_add_observer(r, nsession, &obs_token, request));
  nsession->lg_xmit = &lg_xmit;
  notify_wait_calls = 0;
  coap_ticks(&lg_xmit.last_obs);
  coap_resource_notify_observers_lkd(r, COAP_NOT_DELETING_RESOURCE);
  CU_ASSERT_EQUAL(notify_wait_calls, 0);
  lg_xmit.last_obs = (coap_tick_t)0 - 3 * COAP_TICKS_PER_SECOND;
  coap_resource_notify_observers_lkd(r, COAP_NOT_DELETING_RESOURCE);
  CU_ASSERT_EQUAL(notify_wait_calls, 1);
  nsession->lg_xmit = NULL;
  coap_lock_unlock();

done:
  coap_delete_pdu(lg_xmit.sent_pdu);
  coap_delete_pdu(request);
  if (nsession)
    coap_session_release(nsession);
  coap_free_context(nctx);
}

/* A DTLS record carrying the session's Connection ID from a new address
 * must only move the server session to that address once the record has
 * been decrypted (RFC 9146 Section 6), i.e. when coap_handle_dgram() is
 * called. A forged record that fails decryption is followed by a record
 * from the old address, which must not pick up the forged address. */
static void
t_session_cid_new_address(void) {
  static const uint8_t cid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  /* Content Type Handshake, Client Hello */
  uint8_t hello[14] = { 22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1 };
  /* Content Type CID, CID at offset 11, then the (garbage) record */
  uint8_t cid_rec[24] = { 25, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 9,
                          1, 2, 3, 4, 5, 6, 7, 8, 0, 3, 0xaa, 0xbb, 0xcc
                        };
  /* Empty ACK, as decrypted application data */
  uint8_t ack[4] = { 0x60, 0x00, 0x12, 0x34 };
  coap_context_t *l_ctx;
  coap_endpoint_t *ep;
  coap_session_t *s;
  coap_packet_t packet;
  coap_address_t laddr, peer1, peer2;
  coap_tick_t now;

  coap_address_init(&laddr);
  laddr.size = sizeof(struct sockaddr_in6);
  laddr.addr.sin6.sin6_family = AF_INET6;
  laddr.addr.sin6.sin6_addr = in6addr_loopback;
  laddr.addr.sin6.sin6_port = htons(20006);
  peer1 = laddr;
  peer1.addr.sin6.sin6_port = htons(20007);
  peer2 = laddr;
  peer2.addr.sin6.sin6_port = htons(20008);

  l_ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  ep = coap_new_endpoint(l_ctx, &laddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ep);
  if (!ep)
    goto done;
  /* Treat the endpoint as a DTLS one */
  ep->proto = COAP_PROTO_DTLS;
  coap_ticks(&now);

  memset(&packet, 0, sizeof(packet));
  coap_address_copy(&packet.addr_info.local, &laddr);
  coap_address_copy(&packet.addr_info.remote, &peer1);
  packet.payload = hello;
  packet.length = sizeof(hello);
  coap_lock_lock(goto done);
  s = coap_endpoint_get_session(ep, &packet, now);
  CU_ASSERT_PTR_NOT_NULL(s);
  if (!s) {
    coap_lock_unlock();
    goto done;
  }
  s->type = COAP_SESSION_TYPE_SERVER;
  s->client_cid = coap_new_bin_const(cid, sizeof(cid));

  /* Forged record with the CID from peer2 - not yet authenticated */
  coap_address_copy(&packet.addr_info.remote, &peer2);
  packet.payload = cid_rec;
  packet.length = sizeof(cid_rec);
  CU_ASSERT(coap_endpoint_get_session(ep, &packet, now) == s);
  CU_ASSERT(coap_address_equals(&s->addr_info.remote, &peer1));

  /* Next record comes from peer1 and is decrypted */
  coap_address_copy(&packet.addr_info.remote, &peer1);
  CU_ASSERT(coap_endpoint_get_session(ep, &packet, now) == s);
  coap_handle_dgram(l_ctx, s, ack, sizeof(ack));
  CU_ASSERT(coap_address_equals(&s->addr_info.remote, &peer1));

  /* Client has really moved to peer2 */
  coap_address_copy(&packet.addr_info.remote, &peer2);
  CU_ASSERT(coap_endpoint_get_session(ep, &packet, now) == s);
  coap_handle_dgram(l_ctx, s, ack, sizeof(ack));
  CU_ASSERT(coap_address_equals(&s->addr_info.remote, &peer2));
  CU_ASSERT(coap_endpoint_get_session(ep, &packet, now) == s);
  coap_lock_unlock();

done:
  coap_free_context(l_ctx);
}
#endif /* COAP_SERVER_SUPPORT */

#if COAP_SERVER_SUPPORT
static void
t_session_unlimited_server_sessions(void) {
  coap_context_t *l_ctx;
  coap_endpoint_t *ep;
  coap_packet_t packet;
  coap_address_t laddr;
  coap_session_t *first, *second;
  coap_tick_t now;

  coap_address_init(&laddr);
  laddr.size = sizeof(struct sockaddr_in6);
  laddr.addr.sin6.sin6_family = AF_INET6;
  laddr.addr.sin6.sin6_addr = in6addr_loopback;
  laddr.addr.sin6.sin6_port = 0;

  l_ctx = coap_new_context(NULL);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_context_set_max_server_sessions(l_ctx, 0);
  ep = coap_new_endpoint(l_ctx, &laddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ep);
  if (!ep)
    goto done;

  memset(&packet, 0, sizeof(packet));
  coap_address_copy(&packet.addr_info.local, &ep->bind_addr);
  coap_address_copy(&packet.addr_info.remote, &ep->bind_addr);
  coap_address_set_port(&packet.addr_info.remote, 20010);
  coap_ticks(&now);

  coap_lock_lock(goto done);
  first = coap_endpoint_get_session(ep, &packet, now);
  CU_ASSERT_PTR_NOT_NULL(first);
  if (first) {
    coap_address_set_port(&packet.addr_info.remote, 20011);
    second = coap_endpoint_get_session(ep, &packet, now);
    CU_ASSERT_PTR_NOT_NULL(second);
    CU_ASSERT(first != second);
    CU_ASSERT_EQUAL(l_ctx->current_server_sessions, 2);
  }
  coap_lock_unlock();

done:
  coap_free_context(l_ctx);
}

static int
t_idle_session_check(coap_tick_t last_rx_tx, coap_tick_t now, unsigned int *wait_ms) {
  coap_context_t *l_ctx;
  coap_endpoint_t *ep;
  coap_packet_t packet;
  coap_address_t laddr;
  unsigned int num_sockets;
  int kept = -1;

  coap_address_init(&laddr);
  laddr.size = sizeof(struct sockaddr_in6);
  laddr.addr.sin6.sin6_family = AF_INET6;
  laddr.addr.sin6.sin6_addr = in6addr_loopback;
  laddr.addr.sin6.sin6_port = htons(20009);

  l_ctx = coap_new_context(NULL);
  CU_ASSERT_PTR_NOT_NULL(l_ctx);
  if (!l_ctx)
    return kept;
  ep = coap_new_endpoint(l_ctx, &laddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ep);
  if (ep) {
    memset(&packet, 0, sizeof(packet));
    coap_address_copy(&packet.addr_info.local, &laddr);
    coap_address_copy(&packet.addr_info.remote, &laddr);
    coap_address_set_port(&packet.addr_info.remote, 20010);
    coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
    if (coap_endpoint_get_session(ep, &packet, last_rx_tx)) {
      *wait_ms = coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, now);
      kept = ep->sessions != NULL;
    }
    coap_lock_unlock();
  }
  coap_free_context(l_ctx);
  return kept;
}

static void
t_session_idle_timeout_wrap(void) {
  const coap_tick_t idle = COAP_DEFAULT_SESSION_TIMEOUT * COAP_TICKS_PER_SECOND;
  const coap_tick_t before_wrap = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  unsigned int wait_ms = 0;

  CU_ASSERT(t_idle_session_check(before_wrap, before_wrap + COAP_TICKS_PER_SECOND / 2,
                                 &wait_ms) == 1);
  CU_ASSERT_EQUAL(wait_ms, COAP_DEFAULT_SESSION_TIMEOUT * 1000 - 500);
  CU_ASSERT(t_idle_session_check(before_wrap - idle, COAP_TICKS_PER_SECOND,
                                 &wait_ms) == 0);
}
#endif /* COAP_SERVER_SUPPORT */

#if COAP_SERVER_SUPPORT
static coap_session_t *
t_session_from_port(coap_endpoint_t *ep, uint16_t port, coap_tick_t now) {
  coap_packet_t packet;

  memset(&packet, 0, sizeof(packet));
  coap_address_copy(&packet.addr_info.local, &ep->bind_addr);
  coap_address_copy(&packet.addr_info.remote, &ep->bind_addr);
  coap_address_set_port(&packet.addr_info.remote, port);
  return coap_endpoint_get_session(ep, &packet, now);
}

static int
t_session_has_port(coap_endpoint_t *ep, uint16_t port) {
  coap_session_t *s, *rtmp;

  SESSIONS_ITER(ep->sessions, s, rtmp) {
    if (coap_address_get_port(&s->addr_info.remote) == port)
      return 1;
  }
  return 0;
}

static void
t_session_partial_wrap(void) {
  const coap_tick_t second = COAP_TICKS_PER_SECOND;
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_endpoint_t *ep;
  coap_session_t *older, *newer;
  coap_address_t laddr;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_address_init(&laddr);
  laddr.size = sizeof(struct sockaddr_in6);
  laddr.addr.sin6.sin6_family = AF_INET6;
  laddr.addr.sin6.sin6_addr = in6addr_loopback;
  laddr.addr.sin6.sin6_port = htons(20012);
  ep = coap_new_endpoint(l_ctx, &laddr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(ep);
  if (!ep)
    goto done;
  coap_lock_lock(goto done);

  older = t_session_from_port(ep, 20013, 0);
  CU_ASSERT_PTR_NOT_NULL(older);
  if (older) {
    older->state = COAP_SESSION_STATE_HANDSHAKE;
    older->last_rx_tx = (coap_tick_t)0 - COAP_PARTIAL_SESSION_TIMEOUT_TICKS - second;
  }
  CU_ASSERT_PTR_NOT_NULL(t_session_from_port(ep, 20014, second));
  CU_ASSERT(!t_session_has_port(ep, 20013));

  older = t_session_from_port(ep, 20015, 0);
  newer = t_session_from_port(ep, 20016, 0);
  CU_ASSERT_PTR_NOT_NULL(older);
  CU_ASSERT_PTR_NOT_NULL(newer);
  if (older && newer) {
    older->last_rx_tx = (coap_tick_t)0 - 2 * second;
    newer->last_rx_tx = second;
  }
  l_ctx->max_idle_sessions = 3;
  CU_ASSERT_PTR_NOT_NULL(t_session_from_port(ep, 20017, 2 * second));
  CU_ASSERT(!t_session_has_port(ep, 20015));
  CU_ASSERT(t_session_has_port(ep, 20016));
  coap_lock_unlock();

done:
  coap_free_context(l_ctx);
}
#endif /* COAP_SERVER_SUPPORT */

static unsigned int non_same_mid_responses;

static coap_response_t
non_same_mid_response_handler(coap_session_t *s COAP_UNUSED,
                              const coap_pdu_t *sent COAP_UNUSED,
                              const coap_pdu_t *received COAP_UNUSED,
                              const coap_mid_t mid COAP_UNUSED) {
  non_same_mid_responses++;
  return COAP_RESPONSE_OK;
}

/* A repeated NON response is dropped, but NON responses from different servers
 * to a multicast request are all passed on, even if they have the same mid. */
static void
t_session_non_response_same_mid(void) {
  uint8_t rsp[] = { 0x51, 0x45, 0x12, 0x34, 0x5a, 0xff, 'x' };
  int mcast;
  uint8_t i;

  for (mcast = 0; mcast < 2; mcast++) {
    coap_context_t *l_ctx = coap_new_context(NULL);
    coap_session_t *l_session;
    coap_address_t addr;

    ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
    coap_register_response_handler(l_ctx, non_same_mid_response_handler);
    coap_address_init(&addr);
    addr.size = sizeof(struct sockaddr_in6);
    addr.addr.sin6.sin6_family = AF_INET6;
    addr.addr.sin6.sin6_addr = in6addr_loopback;
    addr.addr.sin6.sin6_port = htons(20005);
    if (mcast) {
      addr.addr.sin6.sin6_addr.s6_addr[0] = 0xff;
      addr.addr.sin6.sin6_addr.s6_addr[1] = 0x02;
    }
    l_session = coap_new_client_session(l_ctx, NULL, &addr, COAP_PROTO_UDP);
    CU_ASSERT_PTR_NOT_NULL(l_session);
    if (l_session) {
      non_same_mid_responses = 0;
      addr.addr.sin6.sin6_addr = in6addr_loopback;
      for (i = 1; i <= 2; i++) {
        if (mcast)
          addr.addr.sin6.sin6_addr.s6_addr[15] = i;
        coap_address_copy(&l_session->addr_info.remote, &addr);
        coap_lock_lock(break);
        coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
        coap_lock_unlock();
      }
      CU_ASSERT(non_same_mid_responses == (mcast ? 2 : 1));
    }
    coap_free_context(l_ctx);
  }
}

#if COAP_SERVER_SUPPORT
static coap_session_t *
loopback_session(coap_context_t *context) {
  coap_address_t addr;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20006);
  return coap_new_client_session(context, NULL, &addr, COAP_PROTO_UDP);
}

static unsigned int repeat_runs;
static unsigned int repeat_sent;
static uint8_t repeat_sent_token;

static void
repeat_handler(coap_resource_t *resource COAP_UNUSED,
               coap_session_t *s COAP_UNUSED,
               const coap_pdu_t *request COAP_UNUSED,
               const coap_string_t *query COAP_UNUSED,
               coap_pdu_t *response) {
  repeat_runs++;
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
}

static ssize_t
repeat_write(coap_session_t *s COAP_UNUSED, const uint8_t *data, size_t datalen) {
  repeat_sent++;
  repeat_sent_token = datalen > 4 ? data[4] : 0;
  return (ssize_t)datalen;
}

/* Returns the number of datagrams sent for the request */
static unsigned int
repeat_receive(coap_session_t *s, coap_pdu_type_t type, coap_mid_t mid,
               uint8_t token) {
  coap_pdu_t *pdu = coap_pdu_init(type, COAP_REQUEST_CODE_GET, mid, 32);
  unsigned int before = repeat_sent;

  CU_ASSERT_PTR_NOT_NULL_FATAL(pdu);
  CU_ASSERT(coap_add_token(pdu, 1, &token));
  CU_ASSERT(coap_add_option(pdu, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"r"));
  coap_lock_lock(return 0);
  coap_dispatch(coap_session_get_context(s), s, pdu);
  coap_lock_unlock();
  coap_delete_pdu(pdu);
  return repeat_sent - before;
}

/* RFC7252 4.5, with the mid of each request, and what the server does for it */
static void
t_session_repeated_request(void) {
  static const struct {
    coap_pdu_type_t type;
    coap_mid_t mid;
    unsigned int sent;
    unsigned int runs;
  } steps[] = {
    { COAP_MESSAGE_CON, 0x1000, 1, 1 },
    { COAP_MESSAGE_NON, 0x1001, 1, 2 }, /* response with mid 0x2000 */
    { COAP_MESSAGE_CON, 0x1000, 1, 2 }, /* repeated: the same ACK */
    { COAP_MESSAGE_NON, 0x1001, 0, 2 }, /* repeated: ignored */
    { COAP_MESSAGE_NON, 0x1002, 1, 3 }, /* response with mid 0x2001 */
    { COAP_MESSAGE_CON, 0x2001, 1, 4 }  /* not a repeat, this was a response */
  };
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_resource_t *resource;
  coap_session_t *s;
  size_t i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  resource = coap_resource_init(coap_make_str_const("r"), 0);
  coap_register_request_handler(resource, COAP_REQUEST_GET, repeat_handler);
  coap_add_resource(l_ctx, resource);
  s = loopback_session(l_ctx);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(s);
  s->sock.lfunc[COAP_LAYER_SESSION].l_write = repeat_write;
  s->tx_mid = 0x1fff;
  repeat_runs = 0;

  for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
    uint8_t token = (uint8_t)steps[i].mid;

    repeat_sent_token = token;
    CU_ASSERT(repeat_receive(s, steps[i].type, steps[i].mid, token) == steps[i].sent);
    CU_ASSERT(repeat_sent_token == token);
    CU_ASSERT(repeat_runs == steps[i].runs);
  }
  coap_free_context(l_ctx);
}

#if COAP_ASYNC_SUPPORT
static coap_async_t *repeat_async;

static void
repeat_later_handler(coap_resource_t *resource COAP_UNUSED,
                     coap_session_t *s,
                     const coap_pdu_t *request,
                     const coap_string_t *query COAP_UNUSED,
                     coap_pdu_t *response) {
  if (coap_find_async(s, coap_pdu_get_token(request))) {
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
    return;
  }
  repeat_runs++;
  repeat_async = coap_register_async(s, request, 0);
}

/*
 * The same for a NON request with a deferred response. The copy that
 * coap_register_async() makes of the request has a mid of the server.
 */
static void
t_session_repeated_deferred_request(void) {
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_resource_t *resource;
  coap_session_t *s;
  coap_mid_t copy;
  coap_tick_t now;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  resource = coap_resource_init(coap_make_str_const("r"), 0);
  coap_register_request_handler(resource, COAP_REQUEST_GET, repeat_later_handler);
  coap_add_resource(l_ctx, resource);
  s = loopback_session(l_ctx);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(s);
  s->sock.lfunc[COAP_LAYER_SESSION].l_write = repeat_write;
  repeat_runs = 0;
  repeat_sent = 0;
  repeat_async = NULL;

  CU_ASSERT(repeat_receive(s, COAP_MESSAGE_NON, 0x1001, 1) == 0);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(repeat_async);
  copy = repeat_async->pdu->mid;
  CU_ASSERT(copy != 0x1001);
  coap_async_trigger(repeat_async);
  coap_ticks(&now);
  coap_lock_lock(return);
  coap_check_async(l_ctx, now + 1, NULL);
  coap_lock_unlock();
  CU_ASSERT(repeat_runs == 1);
  CU_ASSERT(repeat_sent == 1);
  CU_ASSERT(repeat_receive(s, COAP_MESSAGE_NON, 0x1001, 1) == 0);
  CU_ASSERT(repeat_runs == 1);
  /* A new one with the Message ID of the copy */
  repeat_runs = 0;
  CU_ASSERT(repeat_receive(s, COAP_MESSAGE_NON, copy, 2) == 0);
  CU_ASSERT(repeat_runs == 1);
  coap_free_context(l_ctx);
}
#endif /* COAP_ASYNC_SUPPORT */
#endif /* COAP_SERVER_SUPPORT */

static unsigned int send_fail_nacks;
static unsigned int send_fail_responses;
static int send_fail_nack_resend;
static int send_fail_release;

static coap_response_t
send_fail_response_handler(coap_session_t *s,
                           const coap_pdu_t *sent COAP_UNUSED,
                           const coap_pdu_t *received COAP_UNUSED,
                           const coap_mid_t mid COAP_UNUSED) {
  coap_pdu_t *pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET,
                                  coap_new_message_id(s), 64);
  uint8_t token = 0x5b;

  send_fail_responses++;
  /* The session is not disconnected yet, but nothing more is sent on it */
  CU_ASSERT(send_fail_nacks == 0);
  if (pdu) {
    coap_add_token(pdu, 1, &token);
    CU_ASSERT(coap_send(s, pdu) == COAP_INVALID_MID);
  }
  if (send_fail_release) {
    /* The last reference to the session goes */
    coap_session_release(s);
  }
  return COAP_RESPONSE_OK;
}

static void
send_fail_nack_handler(coap_session_t *s,
                       const coap_pdu_t *sent COAP_UNUSED,
                       const coap_nack_reason_t reason COAP_UNUSED,
                       const coap_mid_t mid COAP_UNUSED) {
  send_fail_nacks++;
  if (send_fail_nack_resend) {
    /* This send fails as well */
    coap_pdu_t *pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET,
                                    coap_new_message_id(s), 64);
    uint8_t token = 0x5c;

    send_fail_nack_resend = 0;
    if (pdu) {
      coap_add_token(pdu, 1, &token);
      CU_ASSERT(coap_send(s, pdu) == COAP_INVALID_MID);
    }
  }
}

static int
send_fail_get_data(coap_session_t *s COAP_UNUSED, size_t max, size_t offset,
                   uint8_t *data, size_t *length, void *app_ptr COAP_UNUSED) {
  if (offset >= 4096)
    return 0;
  *length = max < 4096 - offset ? max : 4096 - offset;
  memset(data, 'x', *length);
  return 1;
}

/* A 4.01 with Echo for a request with a large body re-sends the request.
 * If that send fails, the session must not be disconnected (freeing the
 * lg_xmit) until the 4.01 has been dealt with, and nothing more is sent on
 * the session until then. The disconnect then happens, calling the nack
 * handler once, also when the nack handler sends on the session and that
 * send fails, or when the last reference to the session has gone. A PDU
 * received on the session in the same unit of work after the failed send
 * is dropped. */
static void
t_session_send_fail_deferred(void) {
  coap_context_t *l_ctx;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  uint8_t token = 0x5a;
  uint8_t rsp[] = { 0x51, 0x81, 0x12, 0x34, 0x5a,
                    0xd8, 0xef, 1, 2, 3, 4, 5, 6, 7, 8
                  };
  int variant;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20005);

  /*
   * 0: plain, 1: the nack handler sends, 2: the last reference goes,
   * 3: a second PDU is received in the same unit of work
   */
  for (variant = 0; variant < 4; variant++) {
    l_ctx = coap_new_context(NULL);
    ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
    coap_context_set_block_mode(l_ctx, COAP_BLOCK_USE_LIBCOAP);
    coap_register_nack_handler(l_ctx, send_fail_nack_handler);
    coap_register_response_handler(l_ctx, send_fail_response_handler);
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
                                              send_fail_get_data, NULL) == 1);
    CU_ASSERT(coap_send(l_session, pdu) != COAP_INVALID_MID);
    CU_ASSERT_PTR_NOT_NULL(l_session->lg_xmit);

    send_fail_nacks = 0;
    send_fail_responses = 0;
    send_fail_nack_resend = variant == 1;
    send_fail_release = variant == 2;
    coap_lock_lock(goto done);
    /* Only the re-sent request fails, or every send when resending */
    coap_debug_set_packet_fail(variant == 1 ? "1-100" : "1");
    if (variant == 3) {
      /* As the I/O loop does for a read of the session */
      coap_session_hold_lkd(l_session);
      coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
      CU_ASSERT(l_session->disconnect_pending == 1);
      coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
      coap_session_unhold_lkd(l_session);
    } else {
      coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
    }
    coap_debug_set_packet_fail("0%");
    coap_lock_unlock();

    CU_ASSERT(send_fail_responses == 1);
    CU_ASSERT(send_fail_nacks == 1);
    if (variant != 2) {
      CU_ASSERT(l_session->hold_in_use == 0);
      CU_ASSERT(l_session->disconnect_pending == 0);
      CU_ASSERT_PTR_NULL(l_session->lg_xmit);
    }
done:
    coap_free_context(l_ctx);
  }
}

/*
 * The mid of a response in an ACK was chosen by this endpoint, that of a NON or
 * CON response by the peer. So one is never a repeat of the other.
 */
static void
t_session_response_mid_of_each_endpoint(void) {
  /* ACK, NON, the NON again, ACK, CON, the CON again: 0x1234 in all */
  static const uint8_t first[] = { 0x61, 0x51, 0x51, 0x61, 0x41, 0x41 };
  static const unsigned int handled[] = { 1, 2, 2, 3, 4, 4 };
  uint8_t rsp[] = { 0, 0x45, 0x12, 0x34, 0x5a, 0xff, 'x' };
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_session_t *l_session;
  coap_address_t addr;
  size_t i;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_register_response_handler(l_ctx, non_same_mid_response_handler);
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20006);
  l_session = coap_new_client_session(l_ctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT_PTR_NOT_NULL(l_session);
  non_same_mid_responses = 0;
  for (i = 0; l_session && i < sizeof(first); i++) {
    rsp[0] = first[i];
    coap_lock_lock(break);
    coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
    coap_lock_unlock();
    CU_ASSERT(non_same_mid_responses == handled[i]);
  }
  coap_free_context(l_ctx);
}

#if COAP_SERVER_SUPPORT
static unsigned int keepalive_failures;

static int
t_keepalive_event(coap_session_t *s COAP_UNUSED, const coap_event_t event) {
  if (event == COAP_EVENT_KEEPALIVE_FAILURE)
    keepalive_failures++;
  return 0;
}

static int
t_ping_sent(int server, coap_tick_t last_ping, coap_tick_t last_pong, coap_tick_t last_rx_tx,
            coap_tick_t now) {
  coap_context_t *l_ctx;
  coap_session_t *s = NULL;
  coap_address_t addr;
  unsigned int num_sockets;
  int sent = -1;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20011);

  l_ctx = coap_new_context(NULL);
  CU_ASSERT_PTR_NOT_NULL(l_ctx);
  if (!l_ctx)
    return sent;
  coap_context_set_keepalive(l_ctx, 30);
  coap_register_event_handler(l_ctx, t_keepalive_event);
  if (!server)
    s = coap_new_client_session(l_ctx, NULL, &addr, COAP_PROTO_UDP);
  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  if (server) {
    coap_endpoint_t *ep = coap_new_endpoint_lkd(l_ctx, &addr, COAP_PROTO_UDP);
    coap_packet_t packet;

    memset(&packet, 0, sizeof(packet));
    coap_address_copy(&packet.addr_info.local, &addr);
    coap_address_copy(&packet.addr_info.remote, &addr);
    coap_address_set_port(&packet.addr_info.remote, 20012);
    s = ep ? coap_endpoint_get_session(ep, &packet, now) : NULL;
    if (s) {
      coap_session_reference_lkd(s);
      s->ref_subscriptions = 1;
    }
  }
  CU_ASSERT_PTR_NOT_NULL(s);
  if (s) {
    s->last_rx_tx = last_rx_tx;
    s->last_pong = last_pong;
    s->last_ping = last_ping;
    keepalive_failures = 0;
    coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, now);
    sent = s->last_ping == now && keepalive_failures == 0;
    if (server) {
      s->ref_subscriptions = 0;
      coap_session_release_lkd(s);
    }
  }
  coap_lock_unlock();
  coap_free_context(l_ctx);
  return sent;
}

static void
t_session_keepalive_wrap(void) {
  const coap_tick_t ping = 30 * COAP_TICKS_PER_SECOND;
  const coap_tick_t before_wrap = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  const coap_tick_t after_wrap = COAP_TICKS_PER_SECOND / 2;
  const coap_tick_t late_ping = ((coap_tick_t)1 << (sizeof(coap_tick_t) * 8 - 1)) + ping;
  int server;

  for (server = 0; server < 2; server++) {
    CU_ASSERT(t_ping_sent(server, 0, before_wrap, before_wrap, before_wrap + after_wrap) == 0);
    CU_ASSERT(t_ping_sent(server, 0, before_wrap - ping, before_wrap - ping, after_wrap) == 1);
    CU_ASSERT(t_ping_sent(server, before_wrap, after_wrap, after_wrap, after_wrap + ping) == 1);
  }
  CU_ASSERT(t_ping_sent(0, late_ping, 0, late_ping, late_ping + ping) == 0);
  CU_ASSERT(keepalive_failures == 1);
}
#endif /* COAP_SERVER_SUPPORT */

static void
t_session1(void) {
  CU_ASSERT(session->ref == 1);

  coap_session_reference(session);
  CU_ASSERT(session->ref == 2);

  coap_session_release(session);
  CU_ASSERT(session->ref == 1);
}

static void
t_session2(void) {
  CU_ASSERT(session->max_retransmit == COAP_DEFAULT_MAX_RETRANSMIT);
  CU_ASSERT(fpeq(session->ack_timeout, COAP_DEFAULT_ACK_TIMEOUT));
  CU_ASSERT(fpeq(session->ack_random_factor, COAP_DEFAULT_ACK_RANDOM_FACTOR));

  CU_ASSERT(coap_session_get_max_retransmit(session) == COAP_DEFAULT_MAX_RETRANSMIT);
  CU_ASSERT(fpeq(coap_session_get_ack_timeout(session), COAP_DEFAULT_ACK_TIMEOUT));
  CU_ASSERT(fpeq(coap_session_get_ack_random_factor(session), COAP_DEFAULT_ACK_RANDOM_FACTOR));
}

COAP_STATIC_INLINE double
fp_to_double(const coap_fixed_point_t fp) {
  return fp.integer_part + fp.fractional_part/1000.0;
}

COAP_STATIC_INLINE double
q_to_double(uint8_t q) {
  return (double)(q) / (1 << MAX_BITS);
}

/* Calculates the timeout using the following formula:
 *
 * COAP_TICKS_PER_SECOND * ack_timeout * (1 + (ack_random_factor - 1) * r)
 *
 * where @p r is the randomization value represented as Q0.MAX_BITS.
 * This function returns the result as unsigned int to be
 * checked against the result of coap_calc_timeout().
 */
COAP_STATIC_INLINE unsigned int
timeout(const coap_fixed_point_t ack_timeout,
        const coap_fixed_point_t ack_random_factor,
        uint8_t r) {
  const unsigned int ctps = COAP_TICKS_PER_SECOND;
  double ato = fp_to_double(ack_timeout);
  double rnd = 1 + (fp_to_double(ack_random_factor) - 1.0) * q_to_double(r);

  return (unsigned int)(ctps * ato * rnd);
}

/* Checks if @p v is within FP_ERR_THRESHOLD percent of @p ref.  This
 * function returns 1 if it is within range, 0 otherwise.
 */
COAP_STATIC_INLINE int
good_enough(unsigned int v, unsigned int ref) {
#define delta(a,b) (((a) < (b)) ? ((b) - (a)) : ((a) - (b)))
  return (delta(v,ref) / 100.0) <= FP_ERR_THRESHOLD;
}

static void
t_session3(void) {
  const coap_fixed_point_t ato = COAP_DEFAULT_ACK_TIMEOUT;
  const coap_fixed_point_t arf = COAP_DEFAULT_ACK_RANDOM_FACTOR;

  CU_ASSERT(good_enough(coap_calc_timeout(session, 0), timeout(ato, arf, 0)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 12), timeout(ato, arf, 12)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 55), timeout(ato, arf, 55)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 83), timeout(ato, arf, 83)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 117), timeout(ato, arf, 117)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 210), timeout(ato, arf, 210)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 255), timeout(ato, arf, 255)));
}

static void
t_session4(void) {
  const coap_fixed_point_t ato = {8,300};
  const coap_fixed_point_t arf = {2,011};

  coap_session_set_ack_timeout(session, ato);
  coap_session_set_ack_random_factor(session, arf);

  CU_ASSERT(fpeq(coap_session_get_ack_timeout(session), ato));
  CU_ASSERT(fpeq(coap_session_get_ack_random_factor(session), arf));

  CU_ASSERT(good_enough(coap_calc_timeout(session, 0), timeout(ato, arf, 0)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 12), timeout(ato, arf, 12)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 55), timeout(ato, arf, 55)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 83), timeout(ato, arf, 83)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 117), timeout(ato, arf, 117)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 210), timeout(ato, arf, 210)));
  CU_ASSERT(good_enough(coap_calc_timeout(session, 255), timeout(ato, arf, 255)));
}

static void
t_session5(void) {
  coap_session_release(session);

  CU_ASSERT_PTR_NULL(ctx->sessions);
  session = NULL;
}

#if COAP_AF_UNIX_SUPPORT
/*
 * A Unix domain path that is longer than COAP_UNIX_PATH_MAX - 1 after
 * translating %2F is refused, and not truncated.
 */
static void
t_session_unix_path_length(void) {
  coap_address_t addr;
  char path[COAP_UNIX_PATH_MAX + 8];
  char enc[3 * COAP_UNIX_PATH_MAX];
  size_t i;

  memset(path, 'a', sizeof(path));
  path[0] = '/';

  /* the longest path that fits */
  CU_ASSERT_EQUAL(coap_address_set_unix_domain(&addr, (const uint8_t *)path,
                                               COAP_UNIX_PATH_MAX - 1), 1);
  CU_ASSERT(coap_is_af_unix(&addr));
  CU_ASSERT_EQUAL(strlen(addr.addr.cun.sun_path), COAP_UNIX_PATH_MAX - 1);
  CU_ASSERT_EQUAL(memcmp(addr.addr.cun.sun_path, path, COAP_UNIX_PATH_MAX - 1), 0);

  /* one byte more: refused, and nothing of it is an address */
  CU_ASSERT_EQUAL(coap_address_set_unix_domain(&addr, (const uint8_t *)path,
                                               COAP_UNIX_PATH_MAX), 0);
  CU_ASSERT(!coap_is_af_unix(&addr));
  CU_ASSERT_EQUAL(addr.addr.cun.sun_path[0], 0);
  CU_ASSERT_EQUAL(coap_address_set_unix_domain(&addr, (const uint8_t *)path,
                                               sizeof(path)), 0);
  CU_ASSERT(!coap_is_af_unix(&addr));

  /* every '/' written as %2F: the translated length counts */
  for (i = 0; i < COAP_UNIX_PATH_MAX - 1; i++) {
    memcpy(&enc[3 * i], "%2F", 3);
  }
  CU_ASSERT_EQUAL(coap_address_set_unix_domain(&addr, (const uint8_t *)enc,
                                               3 * (COAP_UNIX_PATH_MAX - 1)), 1);
  CU_ASSERT_EQUAL(strlen(addr.addr.cun.sun_path), COAP_UNIX_PATH_MAX - 1);
  memcpy(&enc[3 * (COAP_UNIX_PATH_MAX - 1)], "%2f", 3);
  CU_ASSERT_EQUAL(coap_address_set_unix_domain(&addr, (const uint8_t *)enc,
                                               3 * COAP_UNIX_PATH_MAX), 0);
  CU_ASSERT(!coap_is_af_unix(&addr));
}
#endif /* COAP_AF_UNIX_SUPPORT */

static unsigned int t_rst_writes;

static ssize_t
t_count_rst(coap_session_t *s COAP_UNUSED, const uint8_t *data, size_t len) {
  if (len > 0 && (data[0] & 0x30) == (COAP_MESSAGE_RST << 4))
    t_rst_writes++;
  return (ssize_t)len;
}

static void
t_session_ping_rst_wrap(void) {
  coap_pdu_t *ping = coap_pdu_init(COAP_MESSAGE_CON, 0, 0x1234, 0);
  coap_session_t s;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ping);
  memset(&s, 0, sizeof(s));
  s.context = ctx;
  s.proto = COAP_PROTO_UDP;
  s.state = COAP_SESSION_STATE_ESTABLISHED;
  s.sock.lfunc[COAP_LAYER_SESSION].l_write = t_count_rst;
  s.last_tx_rst = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
  t_rst_writes = 0;

  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  coap_dispatch(ctx, &s, ping);
  coap_dispatch(ctx, &s, ping);
  CU_ASSERT_EQUAL(t_rst_writes, 1);

  s.last_tx_rst = 0;
  t_rst_writes = 0;
  coap_dispatch(ctx, &s, ping);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(t_rst_writes, 1);
  coap_delete_pdu(ping);
}

/* A Confirmable multicast request is dropped, and must not be leaked. */
static void
t_session_mcast_con_dropped(void) {
  coap_pdu_t *req = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET,
                                  0x1234, 0);
  coap_session_t s;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(req);
  memset(&s, 0, sizeof(s));
  s.context = ctx;
  s.proto = COAP_PROTO_UDP;
  s.state = COAP_SESSION_STATE_ESTABLISHED;
  coap_address_init(&s.addr_info.local);
  s.addr_info.local.size = sizeof(struct sockaddr_in6);
  s.addr_info.local.addr.sin6.sin6_family = AF_INET6;
  s.addr_info.local.addr.sin6.sin6_addr.s6_addr[0] = 0xff;
  s.addr_info.local.addr.sin6.sin6_addr.s6_addr[1] = 0x02;
  s.addr_info.local.addr.sin6.sin6_addr.s6_addr[15] = 0xfd;

  coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
  coap_dispatch(ctx, &s, req);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(req->ref, 0);
  coap_delete_pdu(req);
}

#if COAP_SERVER_SUPPORT
/* Only a session based cache entry goes away with its session. */
static void
t_cache_session_release(void) {
  static const coap_cache_session_based_t types[] = {
    COAP_CACHE_NOT_SESSION_BASED,
    COAP_CACHE_IS_SESSION_BASED,
    COAP_CACHE_IS_SESSION_BASED_NO_DATA
  };
  size_t i;

  for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    coap_context_t *l_ctx = coap_new_context(NULL);
    coap_session_t *s;
    coap_pdu_t *req;

    ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
    s = t_setup_session(l_ctx, COAP_PROTO_UDP, 20021);
    req = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1, 64);
    CU_ASSERT(s && req);
    if (s && req) {
      req->session = s;
      coap_add_option(req, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"test");
      CU_ASSERT_PTR_NOT_NULL(coap_new_cache_entry(s, req, COAP_CACHE_RECORD_PDU,
                                                  types[i], 0));
    }
    coap_delete_pdu(req);
    if (s)
      coap_session_release(s);
    CU_ASSERT_EQUAL(l_ctx->cache != NULL, types[i] == COAP_CACHE_NOT_SESSION_BASED);
    if (l_ctx->cache)
      CU_ASSERT_PTR_NULL(coap_cache_get_pdu(l_ctx->cache)->session);
    coap_free_context(l_ctx);
  }
}

static void
t_cache_expire_wrap(void) {
  coap_context_t *l_ctx = coap_new_context(NULL);
  coap_session_t *s = NULL;
  coap_pdu_t *req = NULL;
  coap_cache_entry_t *cp;
  coap_address_t addr;
  coap_tick_t now;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  req = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1, 64);
  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(20020);
  s = coap_new_client_session(l_ctx, NULL, &addr, COAP_PROTO_UDP);
  CU_ASSERT(s && req);
  if (s && req) {
    coap_add_option(req, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"test");
    cp = coap_new_cache_entry(s, req, COAP_CACHE_NOT_RECORD_PDU,
                              COAP_CACHE_IS_SESSION_BASED, 10);
    CU_ASSERT_PTR_NOT_NULL(cp);
    if (cp) {
      coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
      cp->expire_ticks = (coap_tick_t)0 - COAP_TICKS_PER_SECOND;
      coap_expire_cache_entries(l_ctx);
      CU_ASSERT_PTR_NULL(l_ctx->cache);
      coap_lock_unlock();
    }
    cp = coap_new_cache_entry(s, req, COAP_CACHE_NOT_RECORD_PDU,
                              COAP_CACHE_IS_SESSION_BASED, 10);
    CU_ASSERT_PTR_NOT_NULL(cp);
    if (cp) {
      coap_ticks(&now);
      coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
      cp->expire_ticks = now + 10 * COAP_TICKS_PER_SECOND;
      coap_expire_cache_entries(l_ctx);
      CU_ASSERT_PTR_NOT_NULL(l_ctx->cache);
      coap_lock_unlock();
    }
  }
  coap_delete_pdu(req);
  if (s)
    coap_session_release(s);
  coap_free_context(l_ctx);
}
#endif /* COAP_SERVER_SUPPORT */

static unsigned int t_writes;
static uint8_t t_written_code;

static ssize_t
t_count_writes(coap_session_t *s COAP_UNUSED, const uint8_t *data, size_t len) {
  t_writes++;
  t_written_code = len > 1 ? data[1] : 0;
  return (ssize_t)len;
}

/* A request with a truncated option gets a 4.02, but not if it is multicast. */
static void
t_session_malformed_request(void) {
  uint8_t req[] = { 0x41, COAP_REQUEST_CODE_GET, 0x12, 0x34, 0xab,
                    0xbb, 'w', 'e', 'l', 'l'
                  };
  int non;
  int mcast;

  for (non = 0; non < 2; non++) {
    req[0] = non ? 0x51 : 0x41;
    for (mcast = 0; mcast < 2; mcast++) {
      coap_session_t s;

      memset(&s, 0, sizeof(s));
      s.context = ctx;
      s.proto = COAP_PROTO_UDP;
      s.state = COAP_SESSION_STATE_ESTABLISHED;
      s.mtu = COAP_DEFAULT_MTU;
      s.sock.lfunc[COAP_LAYER_SESSION].l_write = t_count_writes;
      coap_address_init(&s.addr_info.local);
      s.addr_info.local.size = sizeof(struct sockaddr_in6);
      s.addr_info.local.addr.sin6.sin6_family = AF_INET6;
      s.addr_info.local.addr.sin6.sin6_addr = in6addr_loopback;
      if (mcast) {
        s.addr_info.local.addr.sin6.sin6_addr.s6_addr[0] = 0xff;
        s.addr_info.local.addr.sin6.sin6_addr.s6_addr[1] = 0x02;
      }
      t_writes = 0;
      t_written_code = 0;

      coap_lock_lock(CU_FAIL_FATAL("cannot lock libcoap"));
      coap_handle_dgram(ctx, &s, req, sizeof(req));
      coap_lock_unlock();
      CU_ASSERT_EQUAL(t_writes, mcast ? 0 : 1);
      CU_ASSERT_EQUAL(t_written_code, mcast ? 0 : COAP_RESPONSE_CODE(402));
    }
  }
}

static void
t_session_max_transmit_time(void) {
  const coap_fixed_point_t large_ack_timeout = { 360, 0 };
  const coap_fixed_point_t fractional_ack_timeout = { 2, 25 };
  coap_session_t timing = {
    .ack_timeout = COAP_DEFAULT_ACK_TIMEOUT,
    .ack_random_factor = COAP_DEFAULT_ACK_RANDOM_FACTOR,
    .max_retransmit = COAP_DEFAULT_MAX_RETRANSMIT
  };

  CU_ASSERT_EQUAL(COAP_MAX_TRANSMIT_WAIT(&timing), 93);
  CU_ASSERT_EQUAL(COAP_MAX_TRANSMIT_SPAN(&timing), 45);

  timing.ack_timeout = large_ack_timeout;
  CU_ASSERT_EQUAL(COAP_MAX_TRANSMIT_WAIT(&timing), 16740);
  CU_ASSERT_EQUAL(COAP_MAX_TRANSMIT_SPAN(&timing), 8100);

  timing.ack_timeout = fractional_ack_timeout;
  CU_ASSERT_EQUAL(COAP_MAX_TRANSMIT_WAIT(&timing), 94);
  CU_ASSERT_EQUAL(COAP_MAX_TRANSMIT_SPAN(&timing), 45);
}

#if !COAP_DISABLE_TCP
static ssize_t
t_capture_pdu(coap_session_t *s, const uint8_t *data, size_t len) {
  coap_pdu_t *pdu = coap_session_get_app_data(s);

  CU_ASSERT(coap_pdu_parse(s->proto, data, len, pdu));
  return (ssize_t)len;
}

static void
t_check_pong(const uint8_t *token, size_t token_len, int custody) {
  coap_pdu_t *ping = coap_pdu_init(COAP_MESSAGE_CON, COAP_SIGNALING_CODE_PING, 0, 0);
  coap_pdu_t *pong = coap_pdu_init(0, 0, 0, 0);
  coap_opt_iterator_t oi;
  coap_session_t s;

  CU_ASSERT_PTR_NOT_NULL(ping);
  CU_ASSERT_PTR_NOT_NULL(pong);
  if (!ping || !pong)
    goto done;
  CU_ASSERT(coap_add_token(ping, token_len, token));
  if (custody)
    CU_ASSERT(coap_add_option(ping, COAP_SIG_OPT_CUSTODY, 0, NULL));

  memset(&s, 0, sizeof(s));
  s.context = ctx;
  s.proto = COAP_PROTO_TCP;
  s.state = COAP_SESSION_STATE_ESTABLISHED;
  s.nstart = COAP_DEFAULT_NSTART;
  s.sock.lfunc[COAP_LAYER_SESSION].l_write = t_capture_pdu;
  coap_session_set_app_data2(&s, pong, NULL);

  coap_lock_lock(goto done);
  coap_dispatch(ctx, &s, ping);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(pong->code, COAP_SIGNALING_CODE_PONG);
  CU_ASSERT_EQUAL(pong->actual_token.length, token_len);
  if (token_len && pong->actual_token.length == token_len)
    CU_ASSERT(memcmp(pong->actual_token.s, token, token_len) == 0);
  CU_ASSERT_PTR_NOT_NULL(coap_check_option(pong, COAP_SIG_OPT_CUSTODY, &oi));
done:
  coap_delete_pdu(ping);
  coap_delete_pdu(pong);
}

static void
t_session_pong_token(void) {
  uint8_t token[300];
  size_t i;

  for (i = 0; i < sizeof(token); i++)
    token[i] = (uint8_t)(i + 1);
  t_check_pong(token, 0, 0);
  t_check_pong(token, 2, 0);
  t_check_pong(token, 2, 1);
  t_check_pong(token, COAP_TOKEN_EXT_1B_BIAS, 0);
  t_check_pong(token, sizeof(token), 1);
}
#endif /* !COAP_DISABLE_TCP */

#if COAP_WS_SUPPORT
static void
t_session_ws_csm_limit(void) {
  static const coap_proto_t protos[] = {
    COAP_PROTO_WS, COAP_PROTO_WSS, COAP_PROTO_TCP, COAP_PROTO_TLS
  };
  static const uint32_t limits[] = { COAP_DEFAULT_MAX_PDU_RX_SIZE, 256 };
  coap_session_t s;
  coap_pdu_t *csm = coap_pdu_init(0, 0, 0, 32);
  uint32_t saved_limit = coap_context_get_csm_max_message_size(ctx);
  size_t i, j;

  ReturnIf_CU_ASSERT_PTR_NOT_NULL(csm);
  memset(&s, 0, sizeof(s));
  s.context = ctx;
  s.sock.lfunc[COAP_LAYER_SESSION].l_write = t_capture_pdu;
  coap_session_set_app_data2(&s, csm, NULL);

  coap_lock_lock(return);
  for (i = 0; i < sizeof(protos) / sizeof(protos[0]); i++) {
    s.proto = protos[i];
    for (j = 0; j < sizeof(limits) / sizeof(limits[0]); j++) {
      coap_opt_iterator_t oi;
      coap_opt_t *opt;
      uint32_t expected;

      coap_context_set_csm_max_message_size(ctx, limits[j]);
      expected = coap_context_get_csm_max_message_size(ctx);
      coap_session_send_csm(&s);
      CU_ASSERT_EQUAL(csm->code, COAP_SIGNALING_CODE_CSM);
      opt = coap_check_option(csm, COAP_SIG_OPT_MAX_MESSAGE_SIZE, &oi);
      CU_ASSERT_PTR_NOT_NULL(opt);
      if (s.proto == COAP_PROTO_WS || s.proto == COAP_PROTO_WSS) {
        size_t capacity = coap_session_max_pdu_rcv_size(&s);
        coap_pdu_t *full = coap_pdu_init(0, 0, 0, capacity);

        /* A WS message has a two-byte CoAP header on the wire. */
        if (expected > COAP_RXBUFFER_SIZE)
          expected = COAP_RXBUFFER_SIZE;
        if (expected > COAP_DEFAULT_MAX_PDU_RX_SIZE - csm->max_hdr_size + 2)
          expected = COAP_DEFAULT_MAX_PDU_RX_SIZE - csm->max_hdr_size + 2;
        CU_ASSERT_EQUAL(capacity + 2, expected);
        CU_ASSERT_PTR_NOT_NULL(full);
        if (full) {
          CU_ASSERT(coap_pdu_resize(full, expected - 2));
          coap_delete_pdu_lkd(full);
        }
      }
      if (opt)
        CU_ASSERT_EQUAL(coap_decode_var_bytes(coap_opt_value(opt), coap_opt_length(opt)), expected);
      CU_ASSERT_EQUAL(s.csm_rcv_mtu, expected);
      CU_ASSERT_EQUAL(s.csm_bert_loc_support, expected > COAP_BERT_BASE);
    }
  }
  coap_context_set_csm_max_message_size(ctx, saved_limit);
  coap_lock_unlock();
  coap_delete_pdu(csm);
}

static const uint8_t *t_ws_rd_src;
static size_t t_ws_rd_avail;

static ssize_t
t_ws_split_read(coap_session_t *s COAP_UNUSED, uint8_t *data, size_t datalen) {
  size_t len = datalen < t_ws_rd_avail ? datalen : t_ws_rd_avail;

  if (len) {
    memcpy(data, t_ws_rd_src, len);
    t_ws_rd_src += len;
    t_ws_rd_avail -= len;
  }
  return (ssize_t)len;
}

/* A WebSocket frame whose data arrives over three reads, where the caller
 * provides a fresh receive buffer for each read */
static void
t_session_ws_split_frame(void) {
  static const uint8_t frame[] = {
    0x82, 0x0a,                                     /* binary, len 10 */
    0x08, 0x45, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H' /* 2.05, token */
  };
  coap_session_t *ws_session;
  uint8_t buf[64];
  uint8_t bufc[64 - (sizeof(frame) - 2)];
  ssize_t ret;

  ws_session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ws_session);
  memset(ws_session, 0, sizeof(coap_session_t));
  ws_session->context = ctx;
  ws_session->proto = COAP_PROTO_WS;
  ws_session->type = COAP_SESSION_TYPE_CLIENT;
  ws_session->sock.lfunc[COAP_LAYER_WS].l_read = t_ws_split_read;
  ws_session->ws = coap_malloc_type(COAP_STRING, sizeof(coap_ws_state_t));
  if (!ws_session->ws) {
    CU_FAIL("cannot allocate WebSocket state");
    coap_free_type(COAP_SESSION, ws_session);
    return;
  }
  memset(ws_session->ws, 0, sizeof(coap_ws_state_t));
  ws_session->ws->state = COAP_SESSION_TYPE_CLIENT;
  ws_session->ws->up = 1;
  memset(bufc, 0x55, sizeof(bufc));

  /* Frame header and the first 2 bytes of data */
  t_ws_rd_src = frame;
  t_ws_rd_avail = 4;
  memset(buf, 0x55, sizeof(buf));
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT(ret == 0);

  /* middle 3 bytes of the data */
  t_ws_rd_avail = 3;
  memset(buf, 0x55, sizeof(buf));
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT(ret == 0);

  /* Remainder of the data */
  t_ws_rd_avail = sizeof(frame) - 4 - 3;
  memset(buf, 0x55, sizeof(buf));
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT(ret == (ssize_t)(sizeof(frame) - 2));
  CU_ASSERT(memcmp(buf, &frame[2], sizeof(frame) - 2) == 0);
  CU_ASSERT(memcmp(bufc, &buf[sizeof(frame) - 2], sizeof(bufc)) == 0);

  coap_free_type(COAP_STRING, ws_session->ws->rd_data);
  coap_free_type(COAP_STRING, ws_session->ws);
  coap_free_type(COAP_SESSION, ws_session);
}

/* A Ping with no token and no options is just the two-byte header */
static void
t_session_ws_empty_ping(void) {
  static const uint8_t ping[] = { 0x00, COAP_SIGNALING_CODE_PING };
  coap_pdu_t *pong = coap_pdu_init(0, 0, 0, 0);
  coap_session_t s;

  CU_ASSERT_PTR_NOT_NULL(pong);
  if (!pong)
    goto done;
  memset(&s, 0, sizeof(s));
  s.context = ctx;
  s.proto = COAP_PROTO_WS;
  s.state = COAP_SESSION_STATE_ESTABLISHED;
  s.nstart = COAP_DEFAULT_NSTART;
  s.sock.flags = COAP_SOCKET_CONNECTED;
  s.sock.lfunc[COAP_LAYER_SESSION].l_read = t_ws_split_read;
  s.sock.lfunc[COAP_LAYER_SESSION].l_write = t_capture_pdu;
  coap_session_set_app_data2(&s, pong, NULL);
  t_ws_rd_src = ping;
  t_ws_rd_avail = sizeof(ping);

  coap_lock_lock(goto done);
  coap_read_session(ctx, &s, 0);
  coap_lock_unlock();
  CU_ASSERT_EQUAL(pong->code, COAP_SIGNALING_CODE_PONG);
done:
  coap_delete_pdu(pong);
}

/* A zero-length binary frame must not leave coap_ws_read() stuck waiting
 * for payload bytes on subsequent frames */
static void
t_session_ws_empty_frame(void) {
  static const uint8_t server_empty[] = { 0x82, 0x00 };
  static const uint8_t server_ping[] = { 0x82, 0x02, 0x00, COAP_SIGNALING_CODE_PING };
  static const uint8_t client_empty[] = { 0x82, 0x80, 0x11, 0x22, 0x33, 0x44 };
  static const uint8_t client_ping[] = {
    0x82, 0x82, 0x11, 0x22, 0x33, 0x44,
    0x11 ^ 0x00, 0x22 ^ COAP_SIGNALING_CODE_PING
  };
  static const uint8_t expected[] = { 0x00, COAP_SIGNALING_CODE_PING };
  coap_session_t *ws_session;
  uint8_t buf[16];
  ssize_t ret;

  ws_session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ws_session);
  memset(ws_session, 0, sizeof(coap_session_t));
  ws_session->context = ctx;
  ws_session->proto = COAP_PROTO_WS;
  ws_session->type = COAP_SESSION_TYPE_CLIENT;
  ws_session->sock.lfunc[COAP_LAYER_WS].l_read = t_ws_split_read;
  ws_session->ws = coap_malloc_type(COAP_STRING, sizeof(coap_ws_state_t));
  if (!ws_session->ws) {
    CU_FAIL("cannot allocate WebSocket state");
    coap_free_type(COAP_SESSION, ws_session);
    return;
  }
  memset(ws_session->ws, 0, sizeof(coap_ws_state_t));
  ws_session->ws->state = COAP_SESSION_TYPE_CLIENT;
  ws_session->ws->up = 1;

  /* Client receives a zero-length frame, then a Ping */
  t_ws_rd_src = server_empty;
  t_ws_rd_avail = sizeof(server_empty);
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT_EQUAL(ret, 0);
  CU_ASSERT_EQUAL(ws_session->ws->all_hdr_in, 0);

  t_ws_rd_src = server_ping;
  t_ws_rd_avail = sizeof(server_ping);
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT_EQUAL(ret, (ssize_t)sizeof(expected));
  if (ret == (ssize_t)sizeof(expected))
    CU_ASSERT(memcmp(buf, expected, sizeof(expected)) == 0);

  /* Server receives a masked zero-length frame, then a masked Ping */
  memset(ws_session->ws, 0, sizeof(coap_ws_state_t));
  ws_session->type = COAP_SESSION_TYPE_SERVER;
  ws_session->ws->state = COAP_SESSION_TYPE_SERVER;
  ws_session->ws->up = 1;

  t_ws_rd_src = client_empty;
  t_ws_rd_avail = sizeof(client_empty);
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT_EQUAL(ret, 0);
  CU_ASSERT_EQUAL(ws_session->ws->all_hdr_in, 0);

  t_ws_rd_src = client_ping;
  t_ws_rd_avail = sizeof(client_ping);
  ret = coap_ws_read(ws_session, buf, sizeof(buf));
  CU_ASSERT_EQUAL(ret, (ssize_t)sizeof(expected));
  if (ret == (ssize_t)sizeof(expected))
    CU_ASSERT(memcmp(buf, expected, sizeof(expected)) == 0);

  coap_free_type(COAP_STRING, ws_session->ws->rd_data);
  coap_free_type(COAP_STRING, ws_session->ws);
  coap_free_type(COAP_SESSION, ws_session);
}

static ssize_t t_ws_write_result;
static int t_ws_closed;

static ssize_t
t_ws_short_write(coap_session_t *s COAP_UNUSED, const uint8_t *data COAP_UNUSED,
                 size_t datalen COAP_UNUSED) {
  return t_ws_write_result;
}

static void
t_ws_count_close(coap_session_t *s) {
  t_ws_closed++;
  s->sock.flags = COAP_SOCKET_EMPTY;
}

static void
t_ws_setup(coap_session_t *s, coap_ws_state_t *ws, coap_session_type_t type) {
  memset(s, 0, sizeof(*s));
  memset(ws, 0, sizeof(*ws));
  s->context = ctx;
  s->proto = COAP_PROTO_WS;
  s->type = type;
  s->state = COAP_SESSION_STATE_ESTABLISHED;
  s->ref = 1;
  s->sock.flags = COAP_SOCKET_NOT_EMPTY | COAP_SOCKET_CONNECTED;
  s->sock.lfunc[COAP_LAYER_SESSION].l_read = coap_ws_read;
  s->sock.lfunc[COAP_LAYER_SESSION].l_close = coap_ws_close;
  s->sock.lfunc[COAP_LAYER_WS].l_read = t_ws_split_read;
  s->sock.lfunc[COAP_LAYER_WS].l_write = t_ws_short_write;
  s->sock.lfunc[COAP_LAYER_WS].l_close = t_ws_count_close;
  s->ws = ws;
  ws->state = type;
  ws->up = 1;
  t_ws_closed = 0;
}

/* The lower layers get closed as well if the Close frame cannot be sent */
static void
t_session_ws_close_not_sent(void) {
  static const coap_session_type_t types[] = {
    COAP_SESSION_TYPE_CLIENT, COAP_SESSION_TYPE_SERVER
  };
  coap_session_t s;
  coap_ws_state_t ws;
  size_t i;

  coap_lock_lock(return);
  for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    /* Nothing is written, or just the first byte */
    for (t_ws_write_result = 0; t_ws_write_result < 2; t_ws_write_result++) {
      t_ws_setup(&s, &ws, types[i]);
      coap_ws_close(&s);
      CU_ASSERT_EQUAL(ws.sent_close, 1);
      CU_ASSERT_EQUAL(t_ws_closed, 1);
      CU_ASSERT(!coap_netif_available(&s));
    }
  }
  coap_lock_unlock();
}

/*
 * The same when a frame from the other end is the reason to close. The session
 * gets disconnected as well, whether a PDU is held back or not.
 */
static void
t_session_ws_read_close_not_sent(void) {
  static const struct {
    coap_session_type_t type;
    size_t length;
    uint8_t data[8];
  } frames[] = {
    { COAP_SESSION_TYPE_CLIENT, 4, { 0x88, 0x02, 0x03, 0xe8 } },             /* Close */
    { COAP_SESSION_TYPE_SERVER, 8, { 0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8 } }, /* Close */
    { COAP_SESSION_TYPE_SERVER, 7, { 0x81, 0x81, 0, 0, 0, 0, 'x' } },        /* text */
    { COAP_SESSION_TYPE_SERVER, 3, { 0x82, 0x01, 'x' } },                    /* no mask */
    { COAP_SESSION_TYPE_SERVER, 8, { 0x82, 0xfe, 0xff, 0xff, 0, 0, 0, 0 } }  /* too big */
  };
  coap_session_t s;
  coap_ws_state_t ws;
  size_t i;
  int held_back;

  coap_lock_lock(return);
  t_ws_write_result = 0;
  for (i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
    for (held_back = 0; held_back < 2; held_back++) {
      t_ws_setup(&s, &ws, frames[i].type);
      if (held_back) {
        coap_pdu_t *pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_RESPONSE_CODE_CONTENT, 1, 0);

        CU_ASSERT_PTR_NOT_NULL(pdu);
        if (!pdu)
          break;
        CU_ASSERT(coap_session_delay_pdu(&s, pdu, NULL) == COAP_PDU_DELAYED);
      }
      t_ws_rd_src = frames[i].data;
      t_ws_rd_avail = frames[i].length;
      coap_read_session(ctx, &s, 0);
      CU_ASSERT(!coap_netif_available(&s));
      CU_ASSERT(s.state == COAP_SESSION_STATE_NONE);
      CU_ASSERT_PTR_NULL(s.delayqueue);
      coap_delete_node_lkd(coap_remove_first_from_delayq(&s));
    }
  }
  coap_lock_unlock();
}
#endif /* COAP_WS_SUPPORT */

#if COAP_SERVER_SUPPORT && COAP_WITH_OBSERVE_PERSIST && (defined(_WIN32) || defined(HAVE_UNISTD_H))
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static void
t_persist_observe_counter_updates(void) {
  coap_context_t *context;
  FILE *fp;
  char line[32];
#ifdef _WIN32
  char dir[MAX_PATH + 1], path[MAX_PATH + 1];
  DWORD len = GetTempPathA(sizeof(dir), dir);
  CU_ASSERT_FATAL(len > 0 && len < sizeof(dir));
  CU_ASSERT_FATAL(GetTempFileNameA(dir, "coa", 0, path) != 0);
#else
  char path[] = "/tmp/libcoap-count-XXXXXX";
  int fd = mkstemp(path);
  CU_ASSERT_FATAL(fd >= 0);
  close(fd);
#endif
  char tmp[sizeof(path) + sizeof(".tmp")];

  snprintf(tmp, sizeof(tmp), "%s.tmp", path);
  context = coap_new_context(NULL);
  if (context && coap_persist_startup(context, NULL, NULL, path, 1)) {
    coap_str_const_t *key = coap_make_str_const("clock");
    int blocked;

    CU_ASSERT(context->track_observe_value_cb(context, key, 10, NULL));
    CU_ASSERT(context->track_observe_value_cb(context, key, 30, NULL));
#ifdef _WIN32
    blocked = CreateDirectoryA(tmp, NULL) != 0;
#else
    blocked = mkdir(tmp, 0700) == 0;
#endif
    CU_ASSERT(blocked);
    if (blocked) {
      CU_ASSERT(!context->track_observe_value_cb(context, key, 40, NULL));
      CU_ASSERT(!context->resource_deleted_cb(context, key, NULL));
#ifdef _WIN32
      CU_ASSERT(RemoveDirectoryA(tmp));
#else
      CU_ASSERT(rmdir(tmp) == 0);
#endif
    }
    fp = fopen(path, "r");
    CU_ASSERT_PTR_NOT_NULL(fp);
    if (fp) {
      CU_ASSERT(fgets(line, sizeof(line), fp) && strcmp(line, "clock 30\n") == 0);
      fclose(fp);
    }
    CU_ASSERT(remove(path) == 0);
    CU_ASSERT(context->resource_deleted_cb(context, key, NULL));
  } else {
    CU_FAIL("cannot start counter persistence");
  }
  if (context) {
    coap_persist_stop(context);
    coap_free_context(context);
  }
  remove(path);
  remove(tmp);
}
#endif

/* Test 6 creates a new session after the original session has been
 * released by test 5 */
static void
t_session6(void) {
  coap_address_t laddr, saddr;
  coap_address_init(&laddr);
  coap_address_init(&saddr);

  CU_ASSERT_PTR_NULL(session);

  laddr.size = sizeof(struct sockaddr_in6);
  laddr.addr.sin6.sin6_family = AF_INET6;
  laddr.addr.sin6.sin6_addr = in6addr_loopback;
  laddr.addr.sin6.sin6_port = htons(COAP_DEFAULT_PORT);

  coap_address_copy(&saddr, &laddr);
  saddr.addr.sin6.sin6_port = htons(20000);

  session = coap_new_client_session(ctx, &saddr, &laddr, COAP_PROTO_UDP);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(session);
  ReturnIf_CU_ASSERT_PTR_NOT_NULL(ctx->sessions);
  CU_ASSERT(session->state == COAP_SESSION_STATE_ESTABLISHED);
  coap_session_release(session);
}

/* This function creates a set of nodes for testing. These nodes
 * will exist for all tests and are modified by coap_insert_node()
 * and coap_remove_from_queue().
 */
static int
t_session_tests_create(void) {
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
t_session_tests_remove(void) {
  coap_free_context(ctx);
  return 0;
}

CU_pSuite
t_init_session_tests(void) {
  CU_pSuite suite;

  suite = CU_add_suite("session",
                       t_session_tests_create, t_session_tests_remove);
  if (!suite) {                        /* signal error */
    fprintf(stderr, "W: cannot add session test suite (%s)\n",
            CU_get_error_msg());

    return NULL;
  }

#define SESSION_TEST(s,t)                                              \
  if (!CU_ADD_TEST(s,t)) {                                              \
    fprintf(stderr, "W: cannot add session test (%s)\n",              \
            CU_get_error_msg());                                      \
  }

#if COAP_SERVER_SUPPORT && COAP_ASYNC_SUPPORT
  SESSION_TEST(suite, t_async_limits);
  SESSION_TEST(suite, t_async_next_due);
  SESSION_TEST(suite, t_async_delay_wrap);
  SESSION_TEST(suite, t_async_delay_tick0);
  SESSION_TEST(suite, t_async_repeat_request);
  SESSION_TEST(suite, t_observe_local_address);
#endif
#if COAP_SERVER_SUPPORT && COAP_WITH_OBSERVE_PERSIST && defined(HAVE_UNISTD_H) && !defined(_WIN32)
  SESSION_TEST(suite, t_persist_dynamic_resources);
  SESSION_TEST(suite, t_persist_incomplete_resource_record);
#endif
  SESSION_TEST(suite, t_session_repeated_elective_options);
  SESSION_TEST(suite, t_session_repeated_critical_options);
  SESSION_TEST(suite, t_session_unknown_critical_option);
  SESSION_TEST(suite, t_session_setup_timeout_wrap);
  SESSION_TEST(suite, t_session_first_timeout);
  SESSION_TEST(suite, t_session_reconnect_wrap);
  SESSION_TEST(suite, t_session1);
  SESSION_TEST(suite, t_session2);
  SESSION_TEST(suite, t_session3);
  SESSION_TEST(suite, t_session4);
  SESSION_TEST(suite, t_session5);
#if COAP_AF_UNIX_SUPPORT
  SESSION_TEST(suite, t_session_unix_path_length);
#endif /* COAP_AF_UNIX_SUPPORT */
  SESSION_TEST(suite, t_session_malformed_request);
  SESSION_TEST(suite, t_session_max_transmit_time);
  SESSION_TEST(suite, t_io_next_timeout_wrap);
  SESSION_TEST(suite, t_session_ping_rst_wrap);
  SESSION_TEST(suite, t_session_mcast_con_dropped);
#if COAP_SERVER_SUPPORT
  SESSION_TEST(suite, t_session_repeated_request);
#if COAP_ASYNC_SUPPORT
  SESSION_TEST(suite, t_session_repeated_deferred_request);
#endif /* COAP_ASYNC_SUPPORT */
  SESSION_TEST(suite, t_session_unlimited_server_sessions);
  SESSION_TEST(suite, t_cache_session_release);
  SESSION_TEST(suite, t_cache_expire_wrap);
  SESSION_TEST(suite, t_session_notify_send_fail);
  SESSION_TEST(suite, t_session_notify_block_wait_wrap);
  SESSION_TEST(suite, t_session_cid_new_address);
  SESSION_TEST(suite, t_session_idle_timeout_wrap);
  SESSION_TEST(suite, t_session_keepalive_wrap);
  SESSION_TEST(suite, t_session_partial_wrap);
#endif /* COAP_SERVER_SUPPORT */
  SESSION_TEST(suite, t_session6);
  SESSION_TEST(suite, t_session_non_response_same_mid);
  SESSION_TEST(suite, t_session_send_fail_deferred);
  SESSION_TEST(suite, t_session_response_mid_of_each_endpoint);
#if COAP_SERVER_SUPPORT && COAP_WITH_OBSERVE_PERSIST && (defined(_WIN32) || defined(HAVE_UNISTD_H))
  SESSION_TEST(suite, t_persist_observe_counter_updates);
#endif
#if !COAP_DISABLE_TCP
  SESSION_TEST(suite, t_session_pong_token);
#endif /* !COAP_DISABLE_TCP */
#if COAP_WS_SUPPORT
  SESSION_TEST(suite, t_session_ws_csm_limit);
  SESSION_TEST(suite, t_session_ws_split_frame);
  SESSION_TEST(suite, t_session_ws_empty_ping);
  SESSION_TEST(suite, t_session_ws_empty_frame);
  SESSION_TEST(suite, t_session_ws_close_not_sent);
  SESSION_TEST(suite, t_session_ws_read_close_not_sent);
#endif /* COAP_WS_SUPPORT */

  return suite;
}
#endif /* COAP_CLIENT_SUPPORT */
