/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */

/* libcoap unit tests
 *
 * Copyright (C) 2021-2027 Jon Shallow <supjps-libcoap@jpshallow.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see
 * README for terms of use.
 */

#include "test_common.h"

#if COAP_OSCORE_SUPPORT && COAP_SERVER_SUPPORT
#include "test_oscore.h"
#include "coap3/coap_oscore_internal.h"
#include "oscore/oscore.h"
#include "oscore/oscore_context.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static coap_context_t *ctx; /* Holds the coap context for most tests */

#define CHECK_SAME(a,b) \
  (sizeof((a)) == (b)->length && memcmp((a), (b)->s, (b)->length) == 0)

#define FailIf_CU_ASSERT_PTR_NOT_NULL(value) CU_ASSERT_PTR_NOT_NULL(value); if ((void*)value == NULL) goto fail

/*
 * If the key derivation fails (here as there is no such algorithm), there is
 * no key. The buffer meant for it, not written to, must not be used as a key.
 */
static void
t_oscore_build_key_fail(void) {
  static const uint8_t secret[16] = { 1, 2, 3 };
  coap_bin_const_t ikm = { sizeof(secret), secret };
  coap_bin_const_t id = { 1, secret };
  coap_str_const_t type = { 3, (const uint8_t *)"Key" };
  oscore_ctx_t osc_ctx;
  coap_bin_const_t *key;

  memset(&osc_ctx, 0, sizeof(osc_ctx));
  osc_ctx.hkdf_alg = COSE_HKDF_ALG_HKDF_SHA_256;
  key = oscore_build_key(&osc_ctx, NULL, &ikm, COSE_ALGORITHM_AES_CCM_16_64_128,
                         &id, &type, 16);
  CU_ASSERT_PTR_NOT_NULL(key);
  coap_delete_bin_const(key);

  osc_ctx.hkdf_alg = (cose_hkdf_alg_t)0;
  key = oscore_build_key(&osc_ctx, NULL, &ikm, COSE_ALGORITHM_AES_CCM_16_64_128,
                         &id, &type, 16);
  CU_ASSERT_PTR_NULL(key);
  coap_delete_bin_const(key);
}

#if COAP_OSCORE_GROUP_SUPPORT
/*
 * A recipient is not added, and is freed, if there is no pairwise key for it.
 * The key pairs are the ones of the example in coap-oscore-conf(5).
 */
static void
t_oscore_pairwise_key_fail(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "complex_sender,config,'\n"
      "sender_id,ascii,\"server\"\n"
      "pairwise_mode,bool,true\n"
      "gs_private_key,pri_asn1,\"302e020100300506032b657004220420"
      "475c40ff2a0ff59290a6e815cf9233a186722bfa9e3f5a5aac9cdc6b50b571af\"\n"
      "gs_public_cred,pub_asn1,\"302a300506032b6570032100"
      "2de63a7f1a003de75debce4b33f02b8efd5dc39a58e59db56d1975ccdc23eae1\"\n"
      "'\n"
      "complex_recipient,config,'\n"
      "recipient_id,ascii,\"client\"\n"
      "pairwise_mode,bool,true\n"
      "gr_public_cred,pub_asn1,\"302a300506032b6570032100"
      "cca3677a114856e5a0e605c13796178fad7c3329a980bc32cb406b928fa23f30\"\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  coap_oscore_rcp_conf_t *rcp_conf;
  coap_bin_const_t *master_secret;
  oscore_ctx_t *osc_ctx;

  if (!coap_oscore_pairwise_is_supported())
    return;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  /* The recipient is added further down */
  rcp_conf = oscore_conf->recipient_chain;
  oscore_conf->recipient_chain = NULL;
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  /* Without a master secret, only the pairwise keys are derived */
  osc_ctx = ctx->p_osc_ctx;
  master_secret = osc_ctx->master_secret;
  osc_ctx->master_secret = NULL;
  osc_ctx->hkdf_alg = (cose_hkdf_alg_t)0;
  CU_ASSERT_PTR_NULL(oscore_add_recipient(osc_ctx, rcp_conf, 0));
  CU_ASSERT_PTR_NULL(osc_ctx->recipient_chain);
  osc_ctx->master_secret = master_secret;
fail:
  oscore_free_contexts(ctx);
}
#endif /* COAP_OSCORE_GROUP_SUPPORT */

/************************************************************************
 ** RFC8613 tests
 ************************************************************************/

/* C.1.1.  Test Vector 1: Key Derivation with Master Salt, Client */
static void
t_oscore_c_1_1(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t sender_key[] = {
    0xf0, 0x91, 0x0e, 0xd7, 0x29, 0x5e, 0x6a, 0xd4,
    0xb5, 0x4f, 0xc7, 0x93, 0x15, 0x43, 0x02, 0xff
  };
  static const uint8_t recipient_key[] = {
    0xff, 0xb1, 0x4e, 0x09, 0x3c, 0x94, 0xc9, 0xca,
    0xc9, 0x47, 0x16, 0x48, 0xb4, 0xf9, 0x87, 0x10
  };
  static const uint8_t common_iv[] = {
    0x46, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x68,
    0xee, 0xfb, 0x54, 0x98, 0x7c
  };
  static const uint8_t sender_nonce[] = {
    0x46, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x68,
    0xee, 0xfb, 0x54, 0x98, 0x7c
  };
  static const uint8_t recipient_nonce[] = {
    0x47, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x69,
    0xee, 0xfb, 0x54, 0x98, 0x7c
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  cose_encrypt0_t cose[1];
  uint8_t nonce_buffer[13];
  coap_bin_const_t nonce = { 13, nonce_buffer };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  CU_ASSERT(CHECK_SAME(sender_key, ctx->p_osc_ctx->sender_context->sender_key));
  CU_ASSERT(CHECK_SAME(recipient_key,
                       ctx->p_osc_ctx->recipient_chain->recipient_key));
  CU_ASSERT(CHECK_SAME(common_iv, ctx->p_osc_ctx->common_iv));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->recipient_chain->recipient_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(recipient_nonce, &nonce));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->sender_context->sender_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(sender_nonce, &nonce));

fail:
  oscore_free_contexts(ctx);
}

/* C.1.2.  Test Vector 1: Key Derivation with Master Salt, Server */
static void
t_oscore_c_1_2(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t sender_key[] = {
    0xff, 0xb1, 0x4e, 0x09, 0x3c, 0x94, 0xc9, 0xca,
    0xc9, 0x47, 0x16, 0x48, 0xb4, 0xf9, 0x87, 0x10
  };
  static const uint8_t recipient_key[] = {
    0xf0, 0x91, 0x0e, 0xd7, 0x29, 0x5e, 0x6a, 0xd4,
    0xb5, 0x4f, 0xc7, 0x93, 0x15, 0x43, 0x02, 0xff
  };
  static const uint8_t common_iv[] = {
    0x46, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x68,
    0xee, 0xfb, 0x54, 0x98, 0x7c
  };
  static const uint8_t sender_nonce[] = {
    0x47, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x69,
    0xee, 0xfb, 0x54, 0x98, 0x7c
  };
  static const uint8_t recipient_nonce[] = {
    0x46, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x68,
    0xee, 0xfb, 0x54, 0x98, 0x7c
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  cose_encrypt0_t cose[1];
  uint8_t nonce_buffer[13];
  coap_bin_const_t nonce = { 13, nonce_buffer };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  CU_ASSERT(CHECK_SAME(sender_key, ctx->p_osc_ctx->sender_context->sender_key));
  CU_ASSERT(CHECK_SAME(recipient_key,
                       ctx->p_osc_ctx->recipient_chain->recipient_key));
  CU_ASSERT(CHECK_SAME(common_iv, ctx->p_osc_ctx->common_iv));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->recipient_chain->recipient_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(recipient_nonce, &nonce));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->sender_context->sender_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(sender_nonce, &nonce));

fail:
  oscore_free_contexts(ctx);
}

/* C.2.1.  Test Vector 2: Key Derivation without Master Salt, Client */
static void
t_oscore_c_2_1(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"00\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t sender_key[] = {
    0x32, 0x1b, 0x26, 0x94, 0x32, 0x53, 0xc7, 0xff,
    0xb6, 0x00, 0x3b, 0x0b, 0x64, 0xd7, 0x40, 0x41
  };
  static const uint8_t recipient_key[] = {
    0xe5, 0x7b, 0x56, 0x35, 0x81, 0x51, 0x77, 0xcd,
    0x67, 0x9a, 0xb4, 0xbc, 0xec, 0x9d, 0x7d, 0xda
  };
  static const uint8_t common_iv[] = {
    0xbe, 0x35, 0xae, 0x29, 0x7d, 0x2d, 0xac, 0xe9,
    0x10, 0xc5, 0x2e, 0x99, 0xf9
  };
  static const uint8_t sender_nonce[] = {
    0xbf, 0x35, 0xae, 0x29, 0x7d, 0x2d, 0xac, 0xe9,
    0x10, 0xc5, 0x2e, 0x99, 0xf9
  };
  static const uint8_t recipient_nonce[] = {
    0xbf, 0x35, 0xae, 0x29, 0x7d, 0x2d, 0xac, 0xe8,
    0x10, 0xc5, 0x2e, 0x99, 0xf9
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  cose_encrypt0_t cose[1];
  uint8_t nonce_buffer[13];
  coap_bin_const_t nonce = { 13, nonce_buffer };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  CU_ASSERT(CHECK_SAME(sender_key, ctx->p_osc_ctx->sender_context->sender_key));
  CU_ASSERT(CHECK_SAME(recipient_key,
                       ctx->p_osc_ctx->recipient_chain->recipient_key));
  CU_ASSERT(CHECK_SAME(common_iv, ctx->p_osc_ctx->common_iv));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->recipient_chain->recipient_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(recipient_nonce, &nonce));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->sender_context->sender_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(sender_nonce, &nonce));

fail:
  oscore_free_contexts(ctx);
}

/* C.2.2.  Test Vector 2: Key Derivation without Master Salt, Server */
static void
t_oscore_c_2_2(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"00\"\n";
  static const uint8_t sender_key[] = {
    0xe5, 0x7b, 0x56, 0x35, 0x81, 0x51, 0x77, 0xcd,
    0x67, 0x9a, 0xb4, 0xbc, 0xec, 0x9d, 0x7d, 0xda
  };
  static const uint8_t recipient_key[] = {
    0x32, 0x1b, 0x26, 0x94, 0x32, 0x53, 0xc7, 0xff,
    0xb6, 0x00, 0x3b, 0x0b, 0x64, 0xd7, 0x40, 0x41
  };
  static const uint8_t common_iv[] = {
    0xbe, 0x35, 0xae, 0x29, 0x7d, 0x2d, 0xac, 0xe9,
    0x10, 0xc5, 0x2e, 0x99, 0xf9
  };
  static const uint8_t sender_nonce[] = {
    0xbf, 0x35, 0xae, 0x29, 0x7d, 0x2d, 0xac, 0xe8,
    0x10, 0xc5, 0x2e, 0x99, 0xf9
  };
  static const uint8_t recipient_nonce[] = {
    0xbf, 0x35, 0xae, 0x29, 0x7d, 0x2d, 0xac, 0xe9,
    0x10, 0xc5, 0x2e, 0x99, 0xf9
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  cose_encrypt0_t cose[1];
  uint8_t nonce_buffer[13];
  coap_bin_const_t nonce = { 13, nonce_buffer };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  CU_ASSERT(CHECK_SAME(sender_key, ctx->p_osc_ctx->sender_context->sender_key));
  CU_ASSERT(CHECK_SAME(recipient_key,
                       ctx->p_osc_ctx->recipient_chain->recipient_key));
  CU_ASSERT(CHECK_SAME(common_iv, ctx->p_osc_ctx->common_iv));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->recipient_chain->recipient_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(recipient_nonce, &nonce));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->sender_context->sender_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(sender_nonce, &nonce));

fail:
  oscore_free_contexts(ctx);
}

/* C.3.1.  Test Vector 3: Key Derivation with ID Context, Client */
static void
t_oscore_c_3_1(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "id_context,hex,\"37cbf3210017a2d3\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t sender_key[] = {
    0xaf, 0x2a, 0x13, 0x00, 0xa5, 0xe9, 0x57, 0x88,
    0xb3, 0x56, 0x33, 0x6e, 0xee, 0xcd, 0x2b, 0x92
  };
  static const uint8_t recipient_key[] = {
    0xe3, 0x9a, 0x0c, 0x7c, 0x77, 0xb4, 0x3f, 0x03,
    0xb4, 0xb3, 0x9a, 0xb9, 0xa2, 0x68, 0x69, 0x9f
  };
  static const uint8_t common_iv[] = {
    0x2c, 0xa5, 0x8f, 0xb8, 0x5f, 0xf1, 0xb8, 0x1c,
    0x0b, 0x71, 0x81, 0xb8, 0x5e
  };
  static const uint8_t sender_nonce[] = {
    0x2c, 0xa5, 0x8f, 0xb8, 0x5f, 0xf1, 0xb8, 0x1c,
    0x0b, 0x71, 0x81, 0xb8, 0x5e
  };
  static const uint8_t recipient_nonce[] = {
    0x2d, 0xa5, 0x8f, 0xb8, 0x5f, 0xf1, 0xb8, 0x1d,
    0x0b, 0x71, 0x81, 0xb8, 0x5e
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  cose_encrypt0_t cose[1];
  uint8_t nonce_buffer[13];
  coap_bin_const_t nonce = { 13, nonce_buffer };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  CU_ASSERT(CHECK_SAME(sender_key, ctx->p_osc_ctx->sender_context->sender_key));
  CU_ASSERT(CHECK_SAME(recipient_key,
                       ctx->p_osc_ctx->recipient_chain->recipient_key));
  CU_ASSERT(CHECK_SAME(common_iv, ctx->p_osc_ctx->common_iv));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->recipient_chain->recipient_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(recipient_nonce, &nonce));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->sender_context->sender_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(sender_nonce, &nonce));

fail:
  oscore_free_contexts(ctx);
}

/* C.3.2.  Test Vector 3: Key Derivation with ID Context, Server */
static void
t_oscore_c_3_2(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "id_context,hex,\"37cbf3210017a2d3\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t sender_key[] = {
    0xe3, 0x9a, 0x0c, 0x7c, 0x77, 0xb4, 0x3f, 0x03,
    0xb4, 0xb3, 0x9a, 0xb9, 0xa2, 0x68, 0x69, 0x9f
  };
  static const uint8_t recipient_key[] = {
    0xaf, 0x2a, 0x13, 0x00, 0xa5, 0xe9, 0x57, 0x88,
    0xb3, 0x56, 0x33, 0x6e, 0xee, 0xcd, 0x2b, 0x92
  };
  static const uint8_t common_iv[] = {
    0x2c, 0xa5, 0x8f, 0xb8, 0x5f, 0xf1, 0xb8, 0x1c,
    0x0b, 0x71, 0x81, 0xb8, 0x5e
  };
  static const uint8_t sender_nonce[] = {
    0x2d, 0xa5, 0x8f, 0xb8, 0x5f, 0xf1, 0xb8, 0x1d,
    0x0b, 0x71, 0x81, 0xb8, 0x5e
  };
  static const uint8_t recipient_nonce[] = {
    0x2c, 0xa5, 0x8f, 0xb8, 0x5f, 0xf1, 0xb8, 0x1c,
    0x0b, 0x71, 0x81, 0xb8, 0x5e
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  cose_encrypt0_t cose[1];
  uint8_t nonce_buffer[13];
  coap_bin_const_t nonce = { 13, nonce_buffer };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  CU_ASSERT(CHECK_SAME(sender_key, ctx->p_osc_ctx->sender_context->sender_key));
  CU_ASSERT(CHECK_SAME(recipient_key,
                       ctx->p_osc_ctx->recipient_chain->recipient_key));
  CU_ASSERT(CHECK_SAME(common_iv, ctx->p_osc_ctx->common_iv));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->recipient_chain->recipient_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(recipient_nonce, &nonce));

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, ctx->p_osc_ctx->sender_context->sender_id);
  cose_encrypt0_set_partial_iv(cose, NULL);
  oscore_generate_nonce(cose, ctx->p_osc_ctx, nonce_buffer, 13);
  CU_ASSERT(CHECK_SAME(sender_nonce, &nonce));

fail:
  oscore_free_contexts(ctx);
}

/* C.4.  Test Vector 4: OSCORE Request, Client */
static void
t_oscore_c_4(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xff, 0x61, 0x2f,
    0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68,
    0xb3, 0x82, 0x5e
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_request,
                          sizeof(unprotected_coap_request), pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  osc_pdu = coap_oscore_new_pdu_encrypted(session, pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(protected_coap_request));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected_coap_request,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
}

/* C.5.  Test Vector 5: OSCORE Request, Client */
static void
t_oscore_c_5(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"00\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x71, 0xc3, 0x00, 0x00, 0xb9, 0x32,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t protected[] = {
    0x44, 0x02, 0x71, 0xc3, 0x00, 0x00, 0xb9, 0x32,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x63, 0x09, 0x14, 0x00, 0xff, 0x4e,
    0xd3, 0x39, 0xa5, 0xa3, 0x79, 0xb0, 0xb8, 0xbc,
    0x73, 0x1f, 0xff, 0xb0
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_request,
                          sizeof(unprotected_coap_request), pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  osc_pdu = coap_oscore_new_pdu_encrypted(session, pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size == sizeof(protected));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
}

/* C.6.  Test Vector 6: OSCORE Request, Client */
static void
t_oscore_c_6(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "id_context,hex,\"37cbf3210017a2d3\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x2f, 0x8e, 0xef, 0x9b, 0xbf, 0x7a,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t protected[] = {
    0x44, 0x02, 0x2f, 0x8e, 0xef, 0x9b, 0xbf, 0x7a,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x6b, 0x19, 0x14, 0x08, 0x37, 0xcb,
    0xf3, 0x21, 0x00, 0x17, 0xa2, 0xd3, 0xff, 0x72,
    0xcd, 0x72, 0x73, 0xfd, 0x33, 0x1a, 0xc4, 0x5c,
    0xff, 0xbe, 0x55, 0xc3
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_request,
                          sizeof(unprotected_coap_request), pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  osc_pdu = coap_oscore_new_pdu_encrypted(session, pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size == sizeof(protected));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
}

/* C.7.  Test Vector 7: OSCORE Response, Server */
static void
t_oscore_c_7(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xff, 0x61, 0x2f,
    0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68,
    0xb3, 0x82, 0x5e
  };
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t unprotected_coap_response[] = {
    0x64, 0x45, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x57,
    0x6f, 0x72, 0x6c, 0x64, 0x21
  };
  static const uint8_t protected_coap_response[] = {
    0x64, 0x44, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x90, 0xff, 0xdb, 0xaa, 0xd1, 0xe9, 0xa7, 0xe7,
    0xb2, 0xa8, 0x13, 0xd3, 0xc3, 0x15, 0x24, 0x37,
    0x83, 0x03, 0xcd, 0xaf, 0xae, 0x11, 0x91, 0x06
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *incoming_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, protected_coap_request,
                          sizeof(protected_coap_request), incoming_pdu);
  CU_ASSERT(result > 0);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_response,
                          sizeof(unprotected_coap_response), pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_SERVER;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;
  session->recipient_ctx->initial_state = 0;
  session->context = ctx;

  /* First, decrypt incoming request to set up all variables for
     sending response */
  osc_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(unprotected_coap_request));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], unprotected_coap_request,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);
  coap_delete_pdu(osc_pdu);
  osc_pdu = NULL;
  coap_delete_pdu(incoming_pdu);
  incoming_pdu = NULL;

  /* Now encrypt the server's response */
  osc_pdu = coap_oscore_new_pdu_encrypted(session, pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(protected_coap_response));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected_coap_response,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(pdu);
  coap_delete_pdu(incoming_pdu);
  coap_delete_pdu(osc_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
}

/*
 * Decrypt the encrypted response from C.7 and check it matches input
 */
static void
t_oscore_c_7_2(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xff, 0x61, 0x2f,
    0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68,
    0xb3, 0x82, 0x5e
  };
  static const uint8_t unprotected_coap_response[] = {
    0x64, 0x45, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x57,
    0x6f, 0x72, 0x6c, 0x64, 0x21
  };
  static const uint8_t protected_coap_response[] = {
    0x64, 0x44, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x90, 0xff, 0xdb, 0xaa, 0xd1, 0xe9, 0xa7, 0xe7,
    0xb2, 0xa8, 0x13, 0xd3, 0xc3, 0x15, 0x24, 0x37,
    0x83, 0x03, 0xcd, 0xaf, 0xae, 0x11, 0x91, 0x06
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *outgoing_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *incoming_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(outgoing_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_request,
                          sizeof(unprotected_coap_request), outgoing_pdu);
  CU_ASSERT(result > 0);
  result = coap_pdu_parse(COAP_PROTO_UDP, protected_coap_response,
                          sizeof(protected_coap_response), incoming_pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;
  session->recipient_ctx->initial_state = 0;
  session->context = ctx;

  /* Send request, so that all associations etc. are correctly set up */

  osc_pdu = coap_oscore_new_pdu_encrypted(session, outgoing_pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(protected_coap_request));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected_coap_request,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);
  coap_delete_pdu(outgoing_pdu);
  outgoing_pdu = NULL;
  coap_delete_pdu(osc_pdu);
  osc_pdu = NULL;

  /* Decrypt the encrypted response */

  osc_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(unprotected_coap_response));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size],
                  unprotected_coap_response,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(incoming_pdu);
  coap_delete_pdu(outgoing_pdu);
  coap_delete_pdu(osc_pdu);
  coap_free(session);
}

/* C.8.  Test Vector 8: OSCORE Response with Partial IV, Server */
static void
t_oscore_c_8(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xff, 0x61, 0x2f,
    0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68,
    0xb3, 0x82, 0x5e
  };
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t unprotected_coap_response[] = {
    0x64, 0x45, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x57,
    0x6f, 0x72, 0x6c, 0x64, 0x21
  };
  static const uint8_t protected_coap_response[] = {
    0x64, 0x44, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x92, 0x01, 0x00, 0xff, 0x4d, 0x4c, 0x13, 0x66,
    0x93, 0x84, 0xb6, 0x73, 0x54, 0xb2, 0xb6, 0x17,
    0x5f, 0xf4, 0xb8, 0x65, 0x8c, 0x66, 0x6a, 0x6c,
    0xf8, 0x8e
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *incoming_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, protected_coap_request,
                          sizeof(protected_coap_request), incoming_pdu);
  CU_ASSERT(result > 0);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_response,
                          sizeof(unprotected_coap_response), pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_SERVER;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;
  session->recipient_ctx->initial_state = 0;
  session->context = ctx;

  /* First, decrypt incoming request to set up all variables for
     sending response */
  osc_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(unprotected_coap_request));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], unprotected_coap_request,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);
  coap_delete_pdu(osc_pdu);
  osc_pdu = NULL;
  coap_delete_pdu(incoming_pdu);
  incoming_pdu = NULL;

  /* Now encrypt the server's response */
  osc_pdu = coap_oscore_new_pdu_encrypted(session, pdu, NULL, 1);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(protected_coap_response));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected_coap_response,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(pdu);
  coap_delete_pdu(incoming_pdu);
  coap_delete_pdu(osc_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
}

/*
 * Decrypt the encrypted response from C.8 and check it matches input
 */
static void
t_oscore_c_8_2(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xff, 0x61, 0x2f,
    0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68,
    0xb3, 0x82, 0x5e
  };
  static const uint8_t unprotected_coap_response[] = {
    0x64, 0x45, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x57,
    0x6f, 0x72, 0x6c, 0x64, 0x21
  };
  static const uint8_t protected_coap_response[] = {
    0x64, 0x44, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x92, 0x01, 0x00, 0xff, 0x4d, 0x4c, 0x13, 0x66,
    0x93, 0x84, 0xb6, 0x73, 0x54, 0xb2, 0xb6, 0x17,
    0x5f, 0xf4, 0xb8, 0x65, 0x8c, 0x66, 0x6a, 0x6c,
    0xf8, 0x8e
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  int result;
  coap_pdu_t *outgoing_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *incoming_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(outgoing_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, unprotected_coap_request,
                          sizeof(unprotected_coap_request), outgoing_pdu);
  CU_ASSERT(result > 0);
  result = coap_pdu_parse(COAP_PROTO_UDP, protected_coap_response,
                          sizeof(protected_coap_response), incoming_pdu);
  CU_ASSERT(result > 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;
  session->context = ctx;

  /* Send request, so that all associations etc. are correctly set up */

  osc_pdu = coap_oscore_new_pdu_encrypted(session, outgoing_pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(protected_coap_request));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size], protected_coap_request,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);
  coap_delete_pdu(outgoing_pdu);
  /* CDI 1566477 */
  outgoing_pdu = NULL;
  coap_delete_pdu(osc_pdu);
  osc_pdu = NULL;

  /* Decrypt the encrypted response */

  osc_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);

  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(unprotected_coap_response));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size],
                  unprotected_coap_response,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(incoming_pdu);
  coap_delete_pdu(outgoing_pdu);
  coap_delete_pdu(osc_pdu);
  coap_free(session);
}

/*
 * The client's decrypted Observe option of each notification must come from
 * that notification's Partial IV (RFC8613 4.1.3.5.2), not the request's.
 */
static void
t_oscore_observe_piv(void) {
  static const char client_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char server_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t token[] = { 0x39, 0x74 };
  static const uint8_t observe_value[] = { 0x02 };
  const coap_str_const_t client_conf = { sizeof(client_conf_data)-1,
                                         (const uint8_t *)client_conf_data
                                       };
  const coap_str_const_t server_conf = { sizeof(server_conf_data)-1,
                                         (const uint8_t *)server_conf_data
                                       };
  coap_oscore_conf_t *oscore_conf;
  coap_context_t *server_ctx = NULL;
  coap_session_t *client = NULL;
  coap_session_t *server = NULL;
  coap_pdu_t *pdu = NULL;
  coap_pdu_t *osc_pdu = NULL;
  coap_pdu_t *plain_pdu = NULL;
  coap_opt_iterator_t opt_iter;
  coap_opt_t *option;
  uint32_t observe[2];
  int i;

  /* Client Sender Sequence Number 20, server 100 */
  oscore_conf = coap_new_oscore_conf(client_conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  server_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx);
  oscore_conf = coap_new_oscore_conf(server_conf, NULL, NULL, 100);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(server_ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx->p_osc_ctx);

  client = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(client);
  memset(client, 0, sizeof(coap_session_t));
  client->context = ctx;
  client->proto = COAP_PROTO_UDP;
  client->type = COAP_SESSION_TYPE_CLIENT;
  client->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  server = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(server);
  memset(server, 0, sizeof(coap_session_t));
  server->context = server_ctx;
  server->proto = COAP_PROTO_UDP;
  server->type = COAP_SESSION_TYPE_SERVER;
  server->recipient_ctx = server_ctx->p_osc_ctx->recipient_chain;
  server->recipient_ctx->initial_state = 0;

  /* Client registers the observation, server decrypts the request */
  pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1,
                      COAP_DEFAULT_MTU);
  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
  CU_ASSERT(coap_add_token(pdu, sizeof(token), token));
  CU_ASSERT(coap_add_option(pdu, COAP_OPTION_OBSERVE, 0, NULL));
  osc_pdu = coap_oscore_new_pdu_encrypted(client, pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
  coap_delete_pdu(pdu);
  pdu = NULL;

  coap_lock_lock(goto fail);
  plain_pdu = coap_oscore_decrypt_pdu(server, osc_pdu);
  coap_lock_unlock();
  FailIf_CU_ASSERT_PTR_NOT_NULL(plain_pdu);
  coap_delete_pdu(plain_pdu);
  plain_pdu = NULL;
  coap_delete_pdu(osc_pdu);
  osc_pdu = NULL;

  /* Server sends two notifications, client decrypts each */
  for (i = 0; i < 2; i++) {
    pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_RESPONSE_CODE(205), 2 + i,
                        COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    CU_ASSERT(coap_add_token(pdu, sizeof(token), token));
    CU_ASSERT(coap_add_option(pdu, COAP_OPTION_OBSERVE,
                              sizeof(observe_value), observe_value));
    CU_ASSERT(coap_add_data(pdu, 1, (const uint8_t *)"x"));
    osc_pdu = coap_oscore_new_pdu_encrypted(server, pdu, NULL, 0);
    FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
    coap_delete_pdu(pdu);
    pdu = NULL;

    coap_lock_lock(goto fail);
    plain_pdu = coap_oscore_decrypt_pdu(client, osc_pdu);
    coap_lock_unlock();
    FailIf_CU_ASSERT_PTR_NOT_NULL(plain_pdu);
    option = coap_check_option(plain_pdu, COAP_OPTION_OBSERVE, &opt_iter);
    FailIf_CU_ASSERT_PTR_NOT_NULL(option);
    observe[i] = coap_decode_var_bytes(coap_opt_value(option),
                                       coap_opt_length(option));
    coap_delete_pdu(plain_pdu);
    plain_pdu = NULL;
    coap_delete_pdu(osc_pdu);
    osc_pdu = NULL;
  }

  /* Server Sender Sequence Numbers 100 and 101 are the Partial IVs */
  CU_ASSERT(observe[0] != observe[1]);
  CU_ASSERT(observe[0] == 100);
  CU_ASSERT(observe[1] == 101);

fail:
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  coap_delete_pdu(plain_pdu);
  oscore_delete_server_associations(client);
  coap_free(client);
  oscore_delete_server_associations(server);
  coap_free(server);
  oscore_free_contexts(ctx);
  coap_free_context(server_ctx);
}

static void
t_oscore_observe_renew_token(void) {
  static const char client_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char server_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t tokens[2][2] = { { 0x39, 0x74 }, { 0x39, 0x75 } };
  const coap_str_const_t client_conf = { sizeof(client_conf_data)-1,
                                         (const uint8_t *)client_conf_data
                                       };
  const coap_str_const_t server_conf = { sizeof(server_conf_data)-1,
                                         (const uint8_t *)server_conf_data
                                       };
  coap_bin_const_t old_token = { sizeof(tokens[0]), tokens[0] };
  coap_oscore_conf_t *oscore_conf;
  coap_context_t *server_ctx = NULL;
  coap_resource_t *resource;
  coap_session_t *client = NULL;
  coap_session_t *server = NULL;
  coap_pdu_t *pdu = NULL;
  coap_pdu_t *osc_pdu = NULL;
  coap_pdu_t *plain_pdu = NULL;
  int i;

  oscore_conf = coap_new_oscore_conf(client_conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  server_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx);
  oscore_conf = coap_new_oscore_conf(server_conf, NULL, NULL, 100);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(server_ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx->p_osc_ctx);

  resource = coap_resource_init(coap_make_str_const("obs"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_resource_set_get_observable(resource, 1);
  coap_add_resource(server_ctx, resource);

  client = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(client);
  memset(client, 0, sizeof(coap_session_t));
  client->context = ctx;
  client->proto = COAP_PROTO_UDP;
  client->type = COAP_SESSION_TYPE_CLIENT;
  client->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  server = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(server);
  memset(server, 0, sizeof(coap_session_t));
  server->context = server_ctx;
  server->proto = COAP_PROTO_UDP;
  server->type = COAP_SESSION_TYPE_SERVER;
  server->recipient_ctx = server_ctx->p_osc_ctx->recipient_chain;
  server->recipient_ctx->initial_state = 0;

  for (i = 0; i < 2; i++) {
    coap_subscription_t *subscription = NULL;

    pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1 + i,
                        COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    CU_ASSERT(coap_add_token(pdu, sizeof(tokens[i]), tokens[i]));
    CU_ASSERT(coap_add_option(pdu, COAP_OPTION_OBSERVE, 0, NULL));
    CU_ASSERT(coap_add_option(pdu, COAP_OPTION_URI_PATH, 3,
                              (const uint8_t *)"obs"));
    osc_pdu = coap_oscore_new_pdu_encrypted(client, pdu, NULL, 0);
    FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
    coap_delete_pdu(pdu);
    pdu = NULL;

    coap_lock_lock(goto fail);
    plain_pdu = coap_oscore_decrypt_pdu(server, osc_pdu);
    if (plain_pdu)
      subscription = coap_add_observer(resource, server,
                                       &plain_pdu->actual_token, plain_pdu);
    coap_lock_unlock();
    FailIf_CU_ASSERT_PTR_NOT_NULL(subscription);
    coap_delete_pdu(plain_pdu);
    plain_pdu = NULL;
    coap_delete_pdu(osc_pdu);
    osc_pdu = NULL;
  }

  coap_lock_lock(goto fail);
  CU_ASSERT_PTR_NULL(oscore_find_association(server, &old_token));
  coap_delete_observers(server_ctx, server);
  coap_lock_unlock();

fail:
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  coap_delete_pdu(plain_pdu);
  oscore_delete_server_associations(client);
  coap_free(client);
  oscore_delete_server_associations(server);
  coap_free(server);
  oscore_free_contexts(ctx);
  coap_free_context(server_ctx);
}

static void
t_oscore_observe_cancel(void) {
  static const char client_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char server_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t token[] = { 0x39, 0x74 };
  static const uint32_t actions[] = { COAP_OBSERVE_ESTABLISH,
                                      COAP_OBSERVE_CANCEL
                                    };
  const coap_str_const_t client_conf = { sizeof(client_conf_data)-1,
                                         (const uint8_t *)client_conf_data
                                       };
  const coap_str_const_t server_conf = { sizeof(server_conf_data)-1,
                                         (const uint8_t *)server_conf_data
                                       };
  coap_bin_const_t obs_token = { sizeof(token), token };
  coap_oscore_conf_t *oscore_conf;
  coap_context_t *server_ctx = NULL;
  coap_session_t *client = NULL;
  coap_session_t *server = NULL;
  coap_pdu_t *pdu = NULL;
  coap_pdu_t *osc_pdu = NULL;
  coap_pdu_t *plain_pdu = NULL;
  uint8_t buf[4];
  size_t i;

  oscore_conf = coap_new_oscore_conf(client_conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  server_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx);
  oscore_conf = coap_new_oscore_conf(server_conf, NULL, NULL, 100);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(server_ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx->p_osc_ctx);

  client = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(client);
  memset(client, 0, sizeof(coap_session_t));
  client->context = ctx;
  client->proto = COAP_PROTO_UDP;
  client->type = COAP_SESSION_TYPE_CLIENT;
  client->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  server = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(server);
  memset(server, 0, sizeof(coap_session_t));
  server->context = server_ctx;
  server->proto = COAP_PROTO_UDP;
  server->type = COAP_SESSION_TYPE_SERVER;
  server->recipient_ctx = server_ctx->p_osc_ctx->recipient_chain;
  server->recipient_ctx->initial_state = 0;

  for (i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
    pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1 + i,
                        COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    CU_ASSERT(coap_add_token(pdu, sizeof(token), token));
    CU_ASSERT(coap_add_option(pdu, COAP_OPTION_OBSERVE,
                              coap_encode_var_safe(buf, sizeof(buf), actions[i]),
                              buf));
    osc_pdu = coap_oscore_new_pdu_encrypted(client, pdu, NULL, 0);
    FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
    coap_delete_pdu(pdu);
    pdu = NULL;

    coap_lock_lock(goto fail);
    plain_pdu = coap_oscore_decrypt_pdu(server, osc_pdu);
    coap_lock_unlock();
    FailIf_CU_ASSERT_PTR_NOT_NULL(plain_pdu);
    coap_delete_pdu(plain_pdu);
    plain_pdu = NULL;
    coap_delete_pdu(osc_pdu);
    osc_pdu = NULL;

    pdu = coap_pdu_init(COAP_MESSAGE_ACK, COAP_RESPONSE_CODE(205), 1 + i,
                        COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    CU_ASSERT(coap_add_token(pdu, sizeof(token), token));
    if (actions[i] == COAP_OBSERVE_ESTABLISH)
      CU_ASSERT(coap_add_option(pdu, COAP_OPTION_OBSERVE,
                                coap_encode_var_safe(buf, sizeof(buf), 2), buf));
    osc_pdu = coap_oscore_new_pdu_encrypted(server, pdu, NULL, 0);
    FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
    coap_delete_pdu(pdu);
    pdu = NULL;
    coap_delete_pdu(osc_pdu);
    osc_pdu = NULL;

    CU_ASSERT((oscore_find_association(server, &obs_token) != NULL) ==
              (actions[i] == COAP_OBSERVE_ESTABLISH));
  }

fail:
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  coap_delete_pdu(plain_pdu);
  oscore_delete_server_associations(client);
  coap_free(client);
  oscore_delete_server_associations(server);
  coap_free(server);
  oscore_free_contexts(ctx);
  coap_free_context(server_ctx);
}

#if COAP_CLIENT_SUPPORT
static ssize_t
t_oscore_discard_write(coap_session_t *session COAP_UNUSED,
                       const uint8_t *data COAP_UNUSED, size_t datalen) {
  return (ssize_t)datalen;
}

static void
t_oscore_notify_handler(coap_resource_t *resource COAP_UNUSED,
                        coap_session_t *session COAP_UNUSED,
                        const coap_pdu_t *request COAP_UNUSED,
                        const coap_string_t *query COAP_UNUSED,
                        coap_pdu_t *response) {
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
  coap_add_data(response, 1, (const uint8_t *)"x");
}

static void
t_oscore_observe_rst(void) {
  static const char client_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char server_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t token[] = { 0x39, 0x74 };
  static const int modes[] = { COAP_RESOURCE_FLAGS_NOTIFY_NON,
                               COAP_RESOURCE_FLAGS_NOTIFY_CON
                             };
  const coap_str_const_t client_conf = { sizeof(client_conf_data)-1,
                                         (const uint8_t *)client_conf_data
                                       };
  const coap_str_const_t server_conf = { sizeof(server_conf_data)-1,
                                         (const uint8_t *)server_conf_data
                                       };
  coap_bin_const_t obs_token = { sizeof(token), token };
  coap_log_t level = coap_get_log_level();
  coap_oscore_conf_t *oscore_conf;
  coap_context_t *server_ctx = NULL;
  coap_resource_t *resource;
  coap_address_t addr;
  coap_session_t *client = NULL;
  coap_session_t *server = NULL;
  coap_pdu_t *pdu = NULL;
  coap_pdu_t *osc_pdu = NULL;
  coap_pdu_t *plain_pdu = NULL;
  size_t i;

  oscore_conf = coap_new_oscore_conf(client_conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  server_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx);
  oscore_conf = coap_new_oscore_conf(server_conf, NULL, NULL, 100);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(server_ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx->p_osc_ctx);
  server_ctx->p_osc_ctx->recipient_chain->initial_state = 0;

  resource = coap_resource_init(coap_make_str_const("obs"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_resource_set_get_observable(resource, 1);
  coap_register_request_handler(resource, COAP_REQUEST_GET, t_oscore_notify_handler);
  coap_add_resource(server_ctx, resource);

  client = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(client);
  memset(client, 0, sizeof(coap_session_t));
  client->context = ctx;
  client->proto = COAP_PROTO_UDP;
  client->type = COAP_SESSION_TYPE_CLIENT;
  client->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  coap_address_init(&addr);
  addr.size = sizeof(struct sockaddr_in6);
  addr.addr.sin6.sin6_family = AF_INET6;
  addr.addr.sin6.sin6_addr = in6addr_loopback;
  addr.addr.sin6.sin6_port = htons(COAP_DEFAULT_PORT);
  server = coap_new_client_session(server_ctx, NULL, &addr, COAP_PROTO_UDP);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server);
  server->sock.lfunc[COAP_LAYER_SESSION].l_write = t_oscore_discard_write;

  for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
    coap_subscription_t *subscription = NULL;

    coap_resource_set_mode(resource, modes[i]);
    pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1 + i,
                        COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    CU_ASSERT(coap_add_token(pdu, sizeof(token), token));
    CU_ASSERT(coap_add_option(pdu, COAP_OPTION_OBSERVE, 0, NULL));
    CU_ASSERT(coap_add_option(pdu, COAP_OPTION_URI_PATH, 3,
                              (const uint8_t *)"obs"));
    osc_pdu = coap_oscore_new_pdu_encrypted(client, pdu, NULL, 0);
    FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
    coap_delete_pdu(pdu);
    pdu = NULL;

    coap_lock_lock(goto fail);
    plain_pdu = coap_oscore_decrypt_pdu(server, osc_pdu);
    if (plain_pdu)
      subscription = coap_add_observer(resource, server,
                                       &plain_pdu->actual_token, plain_pdu);
    coap_lock_unlock();
    FailIf_CU_ASSERT_PTR_NOT_NULL(subscription);
    coap_delete_pdu(plain_pdu);
    plain_pdu = NULL;
    coap_delete_pdu(osc_pdu);
    osc_pdu = NULL;

    server->oscore_encryption = 1;
    coap_resource_notify_observers(resource, NULL);
    coap_check_notify(server_ctx);

    pdu = coap_pdu_init(COAP_MESSAGE_RST, 0, subscription->pdu->mid, 0);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    coap_lock_lock(goto fail);
    coap_set_log_level(COAP_LOG_EMERG);
    coap_dispatch(server_ctx, server, pdu);
    coap_set_log_level(level);
    coap_lock_unlock();
    coap_delete_pdu(pdu);
    pdu = NULL;

    CU_ASSERT_PTR_NULL(coap_find_observer(resource, server, &obs_token));
    CU_ASSERT_PTR_NULL(oscore_find_association(server, &obs_token));
  }

fail:
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  coap_delete_pdu(plain_pdu);
  oscore_delete_server_associations(client);
  coap_free(client);
  if (server)
    coap_session_release(server);
  oscore_free_contexts(ctx);
  coap_free_context(server_ctx);
}
#endif /* COAP_CLIENT_SUPPORT */

/************************************************************************
 ** OSCORE credential storage tests
 ************************************************************************/

static void
t_convert_1(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,ascii,\"server\"\n"
      "recipient_id,ascii,\"client\"\n"
      "recipient_id,ascii,\"client1\"\n"
      "recipient_id,ascii,\"client2\"\n"
      "replay_window,integer,30\n"
      "aead_alg,integer,10\n"
      "hkdf_alg,integer,-10\n";
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp;
  int rcp_count;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf) == 1);

  osc_ctx = ctx->p_osc_ctx;
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx->sender_context);

  /* sender_id == "server" */
  CU_ASSERT(osc_ctx->sender_context->sender_id->length == 6);
  CU_ASSERT(memcmp(osc_ctx->sender_context->sender_id->s, "server", 6) == 0);

  /* 3 recipients in chain */
  rcp_count = 0;
  for (rcp = osc_ctx->recipient_chain; rcp; rcp = rcp->next_recipient)
    rcp_count++;
  CU_ASSERT(rcp_count == 3);

  CU_ASSERT(osc_ctx->aead_alg == 10);
  CU_ASSERT(osc_ctx->hkdf_alg == -10);
  CU_ASSERT(osc_ctx->replay_window_size == 30);

fail:
  oscore_free_contexts(ctx);
}

/* Common config for ref-counting tests */
#define REF_CONF_DATA \
  "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n" \
  "master_salt,hex,\"9e7ca92223786340\"\n" \
  "sender_id,ascii,\"server\"\n" \
  "recipient_id,ascii,\"client\"\n"

/*
 * t_ref_1: Context attached to coap_context.
 * Recipient ref is managed by session attach/release.
 * After all sessions release, recipient is freed but osc_ctx stays.
 */
static void
t_ref_1(void) {
  static const char conf_data[] = REF_CONF_DATA;
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf) == 1);

  osc_ctx = ctx->p_osc_ctx;
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);

  /* After enter_context, recipient ref == 1 */
  rcp_ctx = osc_ctx->recipient_chain;
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);
  CU_ASSERT(rcp_ctx->ref == 1);

  /* Simulate session attaching recipient: ref becomes 2 */
  rcp_ctx->ref++;
  CU_ASSERT(rcp_ctx->ref == 2);

  /* oscore_free_contexts releases the enter_context ref (ref 2 -> 1) */
  oscore_free_contexts(ctx);

  /* Context detached but recipient still alive (ref == 1) */
  CU_ASSERT_PTR_NULL(ctx->p_osc_ctx);
  CU_ASSERT(rcp_ctx->ref == 1);

  /* Session releases its ref - recipient freed */
  oscore_release_recipient_ctx(&rcp_ctx);
  CU_ASSERT_PTR_NULL(rcp_ctx);
  return;

fail:
  oscore_free_contexts(ctx);
}

/*
 * t_ref_2: Context NOT attached to coap_context.
 * When the only session releases its recipient, both the
 * recipient and the oscore context should be freed.
 */
static void
t_ref_2(void) {
  static const char conf_data[] = REF_CONF_DATA;
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf) == 1);

  osc_ctx = ctx->p_osc_ctx;
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);
  rcp_ctx = osc_ctx->recipient_chain;
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);

  /* Simulate session attach: ref 1 -> 2 */
  rcp_ctx->ref++;
  CU_ASSERT(rcp_ctx->ref == 2);

  /* Detach context from coap_context (simulates context teardown while
   * session still holds a ref). This decrements ref by 1 for each
   * recipient via oscore_context_release_recipients. */
  oscore_free_contexts(ctx);
  CU_ASSERT_PTR_NULL(ctx->p_osc_ctx);
  CU_ASSERT(rcp_ctx->ref == 1);

  /* osc_ctx is no longer attached (next == NULL) */
  CU_ASSERT_PTR_NULL(osc_ctx->next);

  /* Session releases - recipient AND context get freed
   * (oscore_release_recipient frees context when not attached and
   * recipient_chain becomes empty). */
  oscore_release_recipient_ctx(&rcp_ctx);
  CU_ASSERT_PTR_NULL(rcp_ctx);
  /* osc_ctx is now freed - no further access. */
  return;

fail:
  oscore_free_contexts(ctx);
}

/*
 * t_ref_3: Add/remove recipient via public API
 * (coap_new_oscore_recipient / coap_delete_oscore_recipient).
 * Verify ref counting is consistent.
 */
static void
t_ref_3(void) {
  static const char conf_data[] = REF_CONF_DATA;
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx;
  coap_bin_const_t *peer_id;
  coap_bin_const_t peer_id_cmp = { 5, (const uint8_t *)"peer1" };
  int rcp_count;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf) == 1);

  osc_ctx = ctx->p_osc_ctx;
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);

  /* Initially 1 recipient ("client") with ref == 1 */
  CU_ASSERT_PTR_NOT_NULL(osc_ctx->recipient_chain);
  CU_ASSERT(osc_ctx->recipient_chain->ref == 1);

  /* Add "peer1" via public API - ownership of peer_id moves in */
  peer_id = coap_new_bin_const((const uint8_t *)"peer1", 5);
  FailIf_CU_ASSERT_PTR_NOT_NULL(peer_id);
  CU_ASSERT(coap_new_oscore_recipient(ctx, peer_id) == 1);

  rcp_count = 0;
  for (rcp_ctx = osc_ctx->recipient_chain; rcp_ctx; rcp_ctx = rcp_ctx->next_recipient)
    rcp_count++;
  CU_ASSERT(rcp_count == 2);

  /* Find peer1 and verify ref */
  for (rcp_ctx = osc_ctx->recipient_chain; rcp_ctx; rcp_ctx = rcp_ctx->next_recipient) {
    if (rcp_ctx->recipient_id->length == peer_id_cmp.length &&
        memcmp(rcp_ctx->recipient_id->s, peer_id_cmp.s, peer_id_cmp.length) == 0)
      break;
  }
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);
  CU_ASSERT(rcp_ctx->ref == 1);

  /* Remove "peer1" via public API */
  CU_ASSERT(coap_delete_oscore_recipient(ctx, &peer_id_cmp) == 1);

  rcp_count = 0;
  for (rcp_ctx = osc_ctx->recipient_chain; rcp_ctx; rcp_ctx = rcp_ctx->next_recipient)
    rcp_count++;
  CU_ASSERT(rcp_count == 1);

  /* Original "client" still there */
  CU_ASSERT_PTR_NOT_NULL(osc_ctx->recipient_chain);

fail:
  oscore_free_contexts(ctx);
}

static int t_find_mode; /* 0 = single rcp, 1 = multi rcp, -1 = return NULL */
static int t_find_calls;

static coap_oscore_conf_t *
test_find_func(const coap_session_t *session,
               const coap_bin_const_t *rcpkey_id,
               const coap_bin_const_t *ctxkey_id) {
  static const char single_conf[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,ascii,\"server\"\n"
      "recipient_id,ascii,\"client\"\n";
  static const char multi_conf[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,ascii,\"server\"\n"
      "recipient_id,ascii,\"client\"\n"
      "recipient_id,ascii,\"client1\"\n"
      "recipient_id,ascii,\"client2\"\n";
  coap_str_const_t conf;

  (void)session;
  (void)rcpkey_id;
  (void)ctxkey_id;

  t_find_calls++;

  if (t_find_mode < 0)
    return NULL;

  if (t_find_mode > 0) {
    conf.s = (const uint8_t *)multi_conf;
    conf.length = sizeof(multi_conf) - 1;
  } else {
    conf.s = (const uint8_t *)single_conf;
    conf.length = sizeof(single_conf) - 1;
  }
  return coap_new_oscore_conf(conf, NULL, NULL, 0);
}

/*
 * A request with an empty kid context (OSCORE option without one: the
 * ctxkey_id has no data pointer) finds the context that has an empty ID
 * Context, without comparing zero bytes from a null pointer.
 */
static void
t_find_empty_id_context(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "id_context,hex,\"\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"02\"\n";
  static const uint8_t rid_data[] = { 0x02 };
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_session_t *session = NULL;
  coap_oscore_conf_t *oscore_conf;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx = NULL;
  coap_bin_const_t rcpkey_id = { sizeof(rid_data), rid_data };
  coap_bin_const_t ctxkey_id = { 0, NULL };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->id_context);
  CU_ASSERT(ctx->p_osc_ctx->id_context->length == 0);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_SERVER;

  coap_lock_lock();
  osc_ctx = oscore_find_context(session, rcpkey_id, &ctxkey_id, NULL, &rcp_ctx);
  coap_lock_unlock();
  CU_ASSERT(osc_ctx == ctx->p_osc_ctx);
  CU_ASSERT_PTR_NOT_NULL(rcp_ctx);

fail:
  coap_free_type(COAP_SESSION, session);
  oscore_free_contexts(ctx);
}

/*
 * t_find_1: External find with single recipient.
 * Context is registered on coap_context and freed with oscore_free_contexts().
 */
static void
t_find_1(void) {
  coap_session_t *session = NULL;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx = NULL;
  coap_bin_const_t rcpkey_id = { 6, (const uint8_t *)"client" };
  coap_bin_const_t ctxkey_id = { 0, (const uint8_t *)"" };

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;

  t_find_mode = 0;
  t_find_calls = 0;
  ctx->oscore_find_cb = test_find_func;

  /* lock to pretend to run from inside coap_io_process */
  coap_lock_lock();
  osc_ctx = oscore_find_context(session, rcpkey_id, &ctxkey_id, NULL, &rcp_ctx);
  coap_lock_unlock();
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);

  CU_ASSERT(t_find_calls == 1);
  CU_ASSERT(oscore_is_context_attached(osc_ctx));
  CU_ASSERT(osc_ctx == ctx->p_osc_ctx);

  /* Single recipient returned */
  CU_ASSERT_PTR_NULL(rcp_ctx->next_recipient);
  CU_ASSERT(rcp_ctx->recipient_id->length == 6);
  CU_ASSERT(memcmp(rcp_ctx->recipient_id->s, "client", 6) == 0);

fail:
  ctx->oscore_find_cb = NULL;
  if (session && session->recipient_ctx)
    oscore_release_recipient_ctx(&session->recipient_ctx);
  oscore_free_contexts(ctx);
  coap_free(session);
}

/*
 * t_find_2: External find with multiple recipients.
 * Only the matching recipient is kept; others are freed.
 */
static void
t_find_2(void) {
  coap_session_t *session = NULL;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx = NULL;
  coap_bin_const_t rcpkey_id = { 7, (const uint8_t *)"client1" };
  coap_bin_const_t ctxkey_id = { 0, (const uint8_t *)"" };

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;

  t_find_mode = 1;
  t_find_calls = 0;
  ctx->oscore_find_cb = test_find_func;

  coap_lock_lock();
  osc_ctx = oscore_find_context(session, rcpkey_id, &ctxkey_id, NULL, &rcp_ctx);
  coap_lock_unlock();

  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);

  CU_ASSERT(oscore_is_context_attached(osc_ctx));
  CU_ASSERT(osc_ctx == ctx->p_osc_ctx);

  /* Only matching recipient "client1" kept */
  CU_ASSERT(rcp_ctx->recipient_id->length == 7);
  CU_ASSERT(memcmp(rcp_ctx->recipient_id->s, "client1", 7) == 0);
  CU_ASSERT_PTR_NULL(rcp_ctx->next_recipient);
  CU_ASSERT(osc_ctx->recipient_chain == rcp_ctx);

fail:
  ctx->oscore_find_cb = NULL;
  if (session && session->recipient_ctx)
    oscore_release_recipient_ctx(&session->recipient_ctx);
  oscore_free_contexts(ctx);
  coap_free(session);
}

/*
 * t_find_ram_reuse: Second session reuses in-RAM context; find_cb runs once.
 */
static void
t_find_ram_reuse(void) {
  coap_session_t *session1 = NULL;
  coap_session_t *session2 = NULL;
  oscore_ctx_t *osc_ctx1;
  oscore_ctx_t *osc_ctx2;
  oscore_recipient_ctx_t *rcp_ctx1 = NULL;
  oscore_recipient_ctx_t *rcp_ctx2 = NULL;
  coap_bin_const_t rcpkey_id = { 6, (const uint8_t *)"client" };
  coap_bin_const_t ctxkey_id = { 0, (const uint8_t *)"" };

  session1 = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session1);
  memset(session1, 0, sizeof(coap_session_t));
  session1->context = ctx;
  session1->proto = COAP_PROTO_UDP;
  session1->type = COAP_SESSION_TYPE_CLIENT;

  session2 = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session2);
  memset(session2, 0, sizeof(coap_session_t));
  session2->context = ctx;
  session2->proto = COAP_PROTO_UDP;
  session2->type = COAP_SESSION_TYPE_CLIENT;

  t_find_mode = 0;
  t_find_calls = 0;
  ctx->oscore_find_cb = test_find_func;

  coap_lock_lock();
  osc_ctx1 = oscore_find_context(session1, rcpkey_id, &ctxkey_id, NULL, &rcp_ctx1);
  osc_ctx2 = oscore_find_context(session2, rcpkey_id, &ctxkey_id, NULL, &rcp_ctx2);
  coap_lock_unlock();

  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx1);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx2);
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx1);
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx2);

  CU_ASSERT(t_find_calls == 1);
  CU_ASSERT(osc_ctx1 == osc_ctx2);
  CU_ASSERT(rcp_ctx1 == rcp_ctx2);
  CU_ASSERT(osc_ctx1 == ctx->p_osc_ctx);

fail:
  ctx->oscore_find_cb = NULL;
  if (session1 && session1->recipient_ctx)
    oscore_release_recipient_ctx(&session1->recipient_ctx);
  if (session2 && session2->recipient_ctx)
    oscore_release_recipient_ctx(&session2->recipient_ctx);
  oscore_free_contexts(ctx);
  coap_free(session1);
  coap_free(session2);
}

#if COAP_WITH_OBSERVE_PERSIST
/*
 * An OSCORE observation is restored after a restart of the server. When its
 * session goes, the context of the application still has the recipient.
 */
static void
t_oscore_persist_observe(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,ascii,\"server\"\n"
      "recipient_id,ascii,\"client\"\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  /* CON GET mid 1, token 01, Observe 0, Uri-Path "x" */
  static const uint8_t request[] = {
    0x41, 0x01, 0x00, 0x01, 0x01, 0x60, 0x51, 'x'
  };
  /* recipient_id "client", and nothing else */
  static const uint8_t info[] = {
    0x85, 0x46, 'c', 'l', 'i', 'e', 'n', 't', 0xf6, 0xf6, 0xf6, 0xf6
  };
  const coap_bin_const_t raw_packet = { sizeof(request), request };
  const coap_bin_const_t oscore_info = { sizeof(info), info };
  coap_context_t *s_ctx;
  coap_endpoint_t *endpoint;
  coap_resource_t *resource;
  coap_subscription_t *sub;
  coap_addr_tuple_t tuple;
  coap_address_t saddr;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;

  s_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_ctx);
  endpoint = coap_new_endpoint(s_ctx, &saddr, COAP_PROTO_UDP);
  FailIf_CU_ASSERT_PTR_NOT_NULL(endpoint);
  resource = coap_resource_init(coap_make_str_const("x"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_resource_set_get_observable(resource, 1);
  coap_add_resource(s_ctx, resource);
  CU_ASSERT(coap_context_oscore_server(s_ctx, coap_new_oscore_conf(conf, NULL,
                                       NULL, 0)) == 1);

  coap_address_copy(&tuple.local, &endpoint->bind_addr);
  coap_address_copy(&tuple.remote, &endpoint->bind_addr);
  coap_address_set_port(&tuple.remote, 40002);
  sub = coap_persist_observe_add(s_ctx, COAP_PROTO_UDP, &endpoint->bind_addr,
                                 &tuple, &raw_packet, &oscore_info);
  FailIf_CU_ASSERT_PTR_NOT_NULL(sub);
  CU_ASSERT_PTR_NOT_NULL(sub->session->recipient_ctx);
  CU_ASSERT_PTR_NOT_NULL(sub->session->associations);

  /* Frees the session */
  coap_free_endpoint(endpoint);
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_ctx->p_osc_ctx);
  CU_ASSERT_PTR_NOT_NULL(s_ctx->p_osc_ctx->recipient_chain);

fail:
  coap_free_context(s_ctx);
}
#endif /* COAP_WITH_OBSERVE_PERSIST */

/*
 * t_find_3: External find returns NULL - falls through to internal storage.
 */
static void
t_find_3(void) {
  static const char conf_data[] = REF_CONF_DATA;
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  coap_session_t *session = NULL;
  oscore_ctx_t *osc_ctx;
  oscore_recipient_ctx_t *rcp_ctx = NULL;
  coap_bin_const_t rcpkey_id = { 6, (const uint8_t *)"client" };
  coap_bin_const_t ctxkey_id = { 0, (const uint8_t *)"" };

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf) == 1);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_CLIENT;

  t_find_mode = -1;
  ctx->oscore_find_cb = test_find_func;

  coap_lock_lock();
  osc_ctx = oscore_find_context(session, rcpkey_id, &ctxkey_id, NULL, &rcp_ctx);
  coap_lock_unlock();

  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_ctx);

  /* Context from internal storage - IS attached */
  CU_ASSERT(osc_ctx == ctx->p_osc_ctx);
  CU_ASSERT_PTR_NOT_NULL(osc_ctx->next);

  /* Recipient found from internal storage */
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx->recipient_id);
  CU_ASSERT(rcp_ctx->recipient_id->length == 6);
  CU_ASSERT(memcmp(rcp_ctx->recipient_id->s, "client", 6) == 0);

fail:
  ctx->oscore_find_cb = NULL;
  oscore_free_contexts(ctx);
  coap_free(session);
}

/*
 * A repeated recipient attachment must not add or remove a reference.
 */
static void
t_find_4(void) {
  static const char conf_data[] = REF_CONF_DATA;
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;
  coap_session_t *session = NULL;
  oscore_recipient_ctx_t *recipient_ctx;
  unsigned int ref;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf) == 1);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  recipient_ctx = ctx->p_osc_ctx->recipient_chain;
  FailIf_CU_ASSERT_PTR_NOT_NULL(recipient_ctx);

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;

  ref = recipient_ctx->ref;
  coap_oscore_session_set_recipient_ctx(session, recipient_ctx);
  CU_ASSERT(recipient_ctx->ref == ref + 1);

  ref = recipient_ctx->ref;
  coap_oscore_session_set_recipient_ctx(session, recipient_ctx);
  CU_ASSERT(recipient_ctx->ref == ref);

fail:
  if (session && session->recipient_ctx)
    oscore_release_recipient_ctx(&session->recipient_ctx);
  coap_free(session);
  oscore_free_contexts(ctx);
}

/*
 * A message that fails decryption must leave the replay window as it was,
 * including when the window was still in its initial state.
 */
static void
t_replay_roll_back(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n"
      "rfc8613_b_1_2,bool,false\n";
  static const uint8_t forged_piv[] = { 0xff };
  static const uint8_t genuine_piv[] = { 0x14 };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  oscore_recipient_ctx_t *rcp_ctx;
  cose_encrypt0_t cose[1];
  coap_bin_const_t piv;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  rcp_ctx = ctx->p_osc_ctx->recipient_chain;
  FailIf_CU_ASSERT_PTR_NOT_NULL(rcp_ctx);

  /* Forged message passes the replay check, then fails decryption */
  cose_encrypt0_init(cose);
  piv.s = forged_piv;
  piv.length = sizeof(forged_piv);
  cose_encrypt0_set_partial_iv(cose, &piv);
  CU_ASSERT(oscore_validate_sender_seq(rcp_ctx, cose) == 1);
  oscore_roll_back_seq(rcp_ctx);

  CU_ASSERT(rcp_ctx->initial_state == 1);
  CU_ASSERT(rcp_ctx->last_seq == 0);
  CU_ASSERT(rcp_ctx->sliding_window == 0);

  /* Genuine message from the peer must still be accepted */
  cose_encrypt0_init(cose);
  piv.s = genuine_piv;
  piv.length = sizeof(genuine_piv);
  cose_encrypt0_set_partial_iv(cose, &piv);
  CU_ASSERT(oscore_validate_sender_seq(rcp_ctx, cose) == 1);
  CU_ASSERT(rcp_ctx->last_seq == 0x14);

fail:
  oscore_free_contexts(ctx);
}

/************************************************************************
 ** Per-recipient state (last_seq / sliding_window) in conf buffer
 ************************************************************************/

/* Basic: all three state fields populate the head of recipient_chain */
static void
t_rcp_state_basic(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,42\n"
      "sliding_window,unsigned64,1023\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 42);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 1023);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 1);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* Boundary: full uint64 range parses correctly */
static void
t_rcp_state_max_64bit(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,18446744073709551614\n"
      "sliding_window,unsigned64,18446744073709551615\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 18446744073709551614ULL);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 18446744073709551615ULL);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 1);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* Only last_seq set: window_initialized still set */
static void
t_rcp_state_only_last_seq(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,7\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 7);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 0);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 1);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* Only sliding_window: window_initialized set */
static void
t_rcp_state_only_sliding_window(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"02\"\n"
      "sliding_window,unsigned64,15\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 0);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 15);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 1);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* No state lines: window_initialized stays 0 */
static void
t_rcp_state_no_state(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"02\"\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 0);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 0);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 0);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* State fields before any recipient_id must reject the conf */
static void
t_rcp_state_before_recipient_id(void) {
  coap_log_t level = coap_get_log_level();
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "last_seq,unsigned64,5\n"
      "recipient_id,hex,\"02\"\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;

  coap_set_log_level(COAP_LOG_CRIT);
  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
  coap_set_log_level(level);
}

/*
 * Multi-recipient: each state line applies to the most recently parsed
 * recipient_id (head of recipient_chain because the parser prepends).
 */
static void
t_rcp_state_multi_recipient(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,11\n"
      "'\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"03\"\n"
      "last_seq,unsigned64,22\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;
  coap_oscore_rcp_conf_t *rcp;
  uint64_t last_seq_for_02 = 0;
  uint64_t last_seq_for_03 = 0;
  int found_02 = 0, found_03 = 0;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);

  for (rcp = oscore_conf->recipient_chain; rcp; rcp = rcp->next_recipient) {
    if (rcp->recipient_id && rcp->recipient_id->length == 1) {
      if (rcp->recipient_id->s[0] == 0x02) {
        last_seq_for_02 = rcp->last_seq;
        found_02 = 1;
      } else if (rcp->recipient_id->s[0] == 0x03) {
        last_seq_for_03 = rcp->last_seq;
        found_03 = 1;
      }
    }
  }
  CU_ASSERT(found_02 && found_03);
  CU_ASSERT(last_seq_for_02 == 11);
  CU_ASSERT(last_seq_for_03 == 22);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* complex_recipient: basic state fields parsed correctly */
static void
t_rcp_state_complex_basic(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'\n"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,99\n"
      "sliding_window,unsigned64,255\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 99);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 255);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 1);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* complex_recipient: only last_seq sets window_initialized */
static void
t_rcp_state_complex_only_last_seq(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'\n"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,5\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = NULL;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf->recipient_chain);

  CU_ASSERT(oscore_conf->recipient_chain->last_seq == 5);
  CU_ASSERT(oscore_conf->recipient_chain->sliding_window == 0);
  CU_ASSERT(oscore_conf->recipient_chain->window_initialized == 1);

  coap_delete_oscore_conf(oscore_conf);
  return;

fail:
  if (oscore_conf)
    coap_delete_oscore_conf(oscore_conf);
}

/* Propagation: flat form - last_seq/sliding_window reach runtime ctx */
static void
t_propagate_flat(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,77\n"
      "sliding_window,unsigned64,511\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);

  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->recipient_chain);

  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->last_seq == 77);
  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->sliding_window == 511);
fail:
  oscore_free_contexts(ctx);
}

/* Propagation: complex_recipient - state fields reach runtime ctx */
static void
t_propagate_complex(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "complex_recipient,config,'\n"
      "recipient_id,hex,\"02\"\n"
      "last_seq,unsigned64,99\n"
      "sliding_window,unsigned64,255\n"
      "'\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);

  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->recipient_chain);

  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->last_seq == 99);
  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->sliding_window == 255);
fail:
  oscore_free_contexts(ctx);
}

/* Propagation: no state in conf - runtime ctx fields remain zero */
static void
t_propagate_no_state(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"02\"\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);

  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->recipient_chain);

  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->last_seq == 0);
  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->sliding_window == 0);
fail:
  oscore_free_contexts(ctx);
}

static void
t_cbor_large_container_count(void) {
  static const uint8_t large_array[] = {
    0x9a, 0x00, 0x01, 0x00, 0x00
  };
  static const uint8_t large_map[] = {
    0xba, 0x00, 0x01, 0x00, 0x00
  };
  const uint8_t *data = large_array;
  size_t buf_len = sizeof(large_array);
  uint8_t *result = NULL;
  size_t len = 0;

  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 1);
  CU_ASSERT_PTR_NULL(result);
  CU_ASSERT(len == 0);
  CU_ASSERT(data == large_array);
  CU_ASSERT(buf_len == sizeof(large_array));

  data = large_map;
  buf_len = sizeof(large_map);
  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 1);
  CU_ASSERT_PTR_NULL(result);
  CU_ASSERT(len == 0);
  CU_ASSERT(data == large_map);
  CU_ASSERT(buf_len == sizeof(large_map));
}

static void
t_cbor_large_value(void) {
  const size_t payload_len = 0x10000;
  const size_t cbor_len = payload_len + 5;
  uint8_t *cbor = malloc(cbor_len);
  const uint8_t *data;
  size_t buf_len;
  uint8_t *result = NULL;
  size_t len = 0;

  CU_ASSERT_PTR_NOT_NULL(cbor);
  if (cbor == NULL)
    return;
  cbor[0] = 0x5a;
  cbor[1] = 0x00;
  cbor[2] = 0x01;
  cbor[3] = 0x00;
  cbor[4] = 0x00;
  memset(&cbor[5], 0xa5, payload_len);
  data = cbor;
  buf_len = cbor_len;

  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 0);
  CU_ASSERT_PTR_NOT_NULL(result);
  CU_ASSERT(len == cbor_len);
  CU_ASSERT(data == cbor + cbor_len);
  CU_ASSERT(buf_len == 0);
  if (result != NULL) {
    CU_ASSERT(memcmp(result, cbor, cbor_len) == 0);
    coap_free_type(COAP_STRING, result);
  }
  free(cbor);
}

#if COAP_OSCORE_GROUP_SUPPORT
static void
t_oscore_group_external_aad(void) {
  static const uint8_t expected[] = {
    0x89, 0x01, 0x84, 0x0a, 0xf6, 0x26, 0xf6, /* version and algorithms */
    0x41, 'K', 0x41, 0x01, 0x40,              /* request KID, PIV and options */
    0x41, 'G', 0x41, 0x20,                    /* KID context and OSCORE option */
    0x41, 0xa0, 0xf6                          /* sender credential and absent GM */
  };
  static const uint8_t option[] = { 0x20 };
  static const uint8_t data[] = { 0xa0 };
  coap_bin_const_t kid = { 1, (const uint8_t *)"K" };
  coap_bin_const_t piv = { 1, (const uint8_t *)"\x01" };
  coap_bin_const_t id = { 1, (const uint8_t *)"G" };
  coap_bin_const_t ccs = { sizeof(data), data };
  coap_crypto_cred_t sender = { 0 };
  oscore_ctx_t group = { 0 };
  cose_encrypt0_t cose[1];
  uint8_t out[sizeof(expected)] = { 0 };

  cose_encrypt0_init(cose);
  cose_encrypt0_set_key_id(cose, &kid);
  cose_encrypt0_set_partial_iv(cose, &piv);
  group.id_context = &id;
  group.aead_alg = COSE_ALGORITHM_AES_CCM_16_64_128;
  group.alg_signature = COSE_ALGORITHM_ES256;
  sender.cred_type = OSCORE_AUTH_CRED_CCS;
  sender.auth_cred = &ccs;

  CU_ASSERT(oscore_prepare_e_aad(&group, cose, option, sizeof(option), &sender,
                                 OSCORE_MODE_GROUP, out, sizeof(out) - 1) == 0);
  CU_ASSERT(oscore_prepare_e_aad(&group, cose, option, sizeof(option), &sender,
                                 OSCORE_MODE_GROUP, out, sizeof(out)) == sizeof(expected));
  CU_ASSERT(memcmp(out, expected, sizeof(expected)) == 0);
}

/*
 * The Group OSCORE Countersignature0 structure has to cover the whole
 * ciphertext.  A payload of 64 KiB or more must still be carried in full,
 * otherwise the signature says nothing about the tail of the message.
 */
static void
t_oscore_sig_structure_large(void) {
  const size_t e_aad_len = 32;
  const size_t text_len = 0x10000 + 100;
  /* array(5), "CounterSignature0", 2 empty byte strings and the 2 byte
   * string headers for the external AAD and the payload. */
  const size_t overhead = 1 + 18 + 2 + 2 + 5;
  const size_t sig_size = e_aad_len + text_len + 30;
  uint8_t *e_aad = malloc(e_aad_len);
  uint8_t *text = malloc(text_len);
  uint8_t *sig = malloc(sig_size);
  size_t sig_len;

  CU_ASSERT_PTR_NOT_NULL(e_aad);
  CU_ASSERT_PTR_NOT_NULL(text);
  CU_ASSERT_PTR_NOT_NULL(sig);
  if (e_aad == NULL || text == NULL || sig == NULL) {
    free(e_aad);
    free(text);
    free(sig);
    return;
  }
  memset(e_aad, 0xa5, e_aad_len);
  memset(text, 0x5a, text_len);
  memset(sig, 0, sig_size);

  sig_len = oscore_prepare_sig_structure(sig, sig_size, e_aad, e_aad_len,
                                         text, text_len);

  CU_ASSERT(sig_len <= sig_size);
  CU_ASSERT(sig_len == e_aad_len + text_len + overhead);
  if (sig_len >= text_len) {
    CU_ASSERT(memcmp(&sig[sig_len - text_len], text, text_len) == 0);
  }
  free(e_aad);
  free(text);
  free(sig);
}
#endif /* COAP_OSCORE_GROUP_SUPPORT */

static void
t_cbor_strip_truncated_and_depth(void) {
  static const uint8_t trunc_headers[] = {
    0x18, 0x19, 0x1a, 0x1b,
    0x3b, 0x5b, 0x7b, 0x9b, 0xbb, 0xdb,
    0x1c, 0x1d, 0x1e, 0x1f,
    0x5f, 0x9f, 0xbf, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xff
  };
  static const uint8_t invalid_simple[] = { 0xf8, 0x18 };
  static const uint8_t valid_tag[] = { 0xd8, 0x20, 0x62, 'o', 'k' };
  static const uint8_t valid_float64[] = {
    0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  static const uint8_t valid_simple32[] = { 0xf8, 0x20 };
  const uint8_t *data;
  size_t buf_len;
  uint8_t *result = NULL;
  size_t len = 0;

  /* 1-byte truncated/invalid headers must fail without reading past buffer */
  for (size_t i = 0; i < sizeof(trunc_headers); i++) {
    uint8_t *one = (uint8_t *)malloc(1);
    CU_ASSERT_PTR_NOT_NULL(one);
    if (one == NULL)
      return;
    one[0] = trunc_headers[i];
    data = one;
    buf_len = 1;
    CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 1);
    CU_ASSERT_PTR_NULL(result);
    CU_ASSERT(len == 0);
    CU_ASSERT(data == one);
    CU_ASSERT(buf_len == 1);
    free(one);
  }

  /* RFC 8949 reserved 1-byte simple value 24 */
  data = invalid_simple;
  buf_len = sizeof(invalid_simple);
  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 1);
  CU_ASSERT_PTR_NULL(result);

  /* Excessive nesting depth must fail cleanly without stack overflow */
  {
    const size_t depth = OSCORE_CBOR_MAX_DEPTH + 16;
    uint8_t *deep = (uint8_t *)malloc(depth + 1);
    CU_ASSERT_PTR_NOT_NULL(deep);
    if (deep != NULL) {
      memset(deep, 0x81, depth);
      deep[depth] = 0x00;
      data = deep;
      buf_len = depth + 1;
      CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 1);
      CU_ASSERT_PTR_NULL(result);
      CU_ASSERT(data == deep);
      CU_ASSERT(buf_len == depth + 1);
      free(deep);
    }
  }

  /* Valid multi-byte tag + tagged text string */
  data = valid_tag;
  buf_len = sizeof(valid_tag);
  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 0);
  CU_ASSERT_PTR_NOT_NULL(result);
  CU_ASSERT(len == sizeof(valid_tag));
  CU_ASSERT(buf_len == 0);
  if (result) {
    CU_ASSERT(memcmp(result, valid_tag, sizeof(valid_tag)) == 0);
    coap_free_type(COAP_STRING, result);
  }

  /* Valid IEEE 754 binary64 float and simple value 32 */
  data = valid_float64;
  buf_len = sizeof(valid_float64);
  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 0);
  CU_ASSERT(len == sizeof(valid_float64));
  coap_free_type(COAP_STRING, result);

  data = valid_simple32;
  buf_len = sizeof(valid_simple32);
  CU_ASSERT(oscore_cbor_strip_value(&data, &buf_len, &result, &len) == 0);
  CU_ASSERT(len == sizeof(valid_simple32));
  coap_free_type(COAP_STRING, result);
}

static void
t_cbor_put_sequence(void) {
  /* Tag 1000 on [true, false, null, -25, 65536, {"k": h'0102'}] */
  static const uint8_t expected[] = {
    0xd9, 0x03, 0xe8, 0x86, 0xf5, 0xf4, 0xf6, 0x38, 0x18,
    0x1a, 0x00, 0x01, 0x00, 0x00, 0xa1, 0x61, 'k', 0x42, 0x01, 0x02
  };
  static const uint8_t bytes[] = { 0x01, 0x02 };
  uint8_t buf[sizeof(expected)] = { 0 };
  uint8_t *p = buf;
  size_t rem = sizeof(buf);
  size_t used = 0;

  CU_ASSERT(oscore_cbor_put_tag(&p, &rem, 1000, &used) == 1);
  CU_ASSERT(used == 3);
  CU_ASSERT(oscore_cbor_put_array(&p, &rem, 6, &used) == 1);
  CU_ASSERT(oscore_cbor_put_true(&p, &rem, &used) == 1);
  CU_ASSERT(oscore_cbor_put_false(&p, &rem, &used) == 1);
  CU_ASSERT(oscore_cbor_put_nil(&p, &rem, &used) == 1);
  CU_ASSERT(oscore_cbor_put_negative(&p, &rem, 25, &used) == 1);
  CU_ASSERT(oscore_cbor_put_unsigned(&p, &rem, 65536, &used) == 1);
  CU_ASSERT(oscore_cbor_put_map(&p, &rem, 1, &used) == 1);
  CU_ASSERT(oscore_cbor_put_text(&p, &rem, "k", 1, &used) == 1);
  CU_ASSERT(oscore_cbor_put_bytes(&p, &rem, bytes, sizeof(bytes), &used) == 1);
  CU_ASSERT(used == sizeof(expected));
  CU_ASSERT(p == buf + sizeof(buf));
  CU_ASSERT(rem == 0);
  CU_ASSERT(memcmp(buf, expected, sizeof(expected)) == 0);
}

static void
t_cbor_put_bounds_and_edge_cases(void) {
  uint8_t *heap_end = (uint8_t *)malloc(1);
  uint8_t *p;
  size_t rem;
  size_t used = 0;
  uint8_t buf[32];
  const uint8_t *rp;
  size_t rlen;
  int64_t num = 0;
  uint8_t simple = 0;

  CU_ASSERT_PTR_NOT_NULL(heap_end);
  if (heap_end == NULL)
    return;

  /* Zero-capacity buffer at exact heap boundary: every put_* must return 0 */
  p = heap_end + 1;
  rem = 0;
  CU_ASSERT(oscore_cbor_put_nil(&p, &rem, &used) == 0);
  CU_ASSERT(oscore_cbor_put_true(&p, &rem, &used) == 0);
  CU_ASSERT(oscore_cbor_put_false(&p, &rem, &used) == 0);
  CU_ASSERT(oscore_cbor_put_unsigned(&p, &rem, 0, &used) == 0);
  CU_ASSERT(oscore_cbor_put_number(&p, &rem, -1, &used) == 0);
  CU_ASSERT(oscore_cbor_put_negative(&p, &rem, 1, &used) == 0);
  CU_ASSERT(oscore_cbor_put_simple_value(&p, &rem, 20, &used) == 0);
  CU_ASSERT(oscore_cbor_put_tag(&p, &rem, 1, &used) == 0);
  CU_ASSERT(oscore_cbor_put_array(&p, &rem, 5, &used) == 0);
  CU_ASSERT(oscore_cbor_put_map(&p, &rem, 2, &used) == 0);
  CU_ASSERT(oscore_cbor_put_bytes(&p, &rem, NULL, 0, &used) == 0);
  CU_ASSERT(oscore_cbor_put_text(&p, &rem, NULL, 0, &used) == 0);
  CU_ASSERT(p == heap_end + 1);
  CU_ASSERT(rem == 0);
  CU_ASSERT(used == 0);
  free(heap_end);

  /* A header that fits without its payload must not be written. */
  p = buf;
  rem = 4;
  used = 7;
  buf[0] = 0xa5;
  CU_ASSERT(oscore_cbor_put_text(&p, &rem, "hello world", 11, &used) == 0);
  CU_ASSERT(p == buf && rem == 4 && used == 7 && buf[0] == 0xa5);
  CU_ASSERT(oscore_cbor_put_bytes(&p, &rem, (const uint8_t *)"hello world", 11, &used) == 0);
  CU_ASSERT(p == buf && rem == 4 && used == 7 && buf[0] == 0xa5);

  /* The byte count must not wrap even if the buffer has room. */
  used = SIZE_MAX - 1;
  CU_ASSERT(oscore_cbor_put_unsigned(&p, &rem, 24, &used) == 0);
  CU_ASSERT(p == buf && rem == 4 && used == SIZE_MAX - 1 && buf[0] == 0xa5);

  /* Empty text/bytes with NULL pointer succeeds; non-empty NULL fails */
  p = buf;
  rem = sizeof(buf);
  used = 0;
  CU_ASSERT(oscore_cbor_put_text(&p, &rem, NULL, 0, &used) == 1);
  CU_ASSERT(buf[0] == 0x60);
  CU_ASSERT(oscore_cbor_put_bytes(&p, &rem, NULL, 0, &used) == 1);
  CU_ASSERT(buf[1] == 0x40);
  CU_ASSERT(oscore_cbor_put_text(&p, &rem, NULL, 3, &used) == 0);
  CU_ASSERT(oscore_cbor_put_bytes(&p, &rem, NULL, 3, &used) == 0);
  CU_ASSERT(p == buf + 2 && rem == sizeof(buf) - 2 && used == 2);

  /* INT64_MIN and INT64_MAX round-trip without UB */
  p = buf;
  rem = sizeof(buf);
  used = 0;
  CU_ASSERT(oscore_cbor_put_number(&p, &rem, INT64_MIN, &used) == 1);
  CU_ASSERT(used == 9);
  CU_ASSERT(oscore_cbor_put_number(&p, &rem, INT64_MAX, &used) == 1);
  CU_ASSERT(used == 18);
  rp = buf;
  rlen = (size_t)(p - buf);
  CU_ASSERT(oscore_cbor_get_number(&rp, &rlen, &num) == 0);
  CU_ASSERT(num == INT64_MIN);
  CU_ASSERT(oscore_cbor_get_number(&rp, &rlen, &num) == 0);
  CU_ASSERT(num == INT64_MAX);
  CU_ASSERT(rlen == 0);

  /* Non-positive magnitude for put_negative and reserved simple values fail */
  p = buf;
  rem = sizeof(buf);
  used = 0;
  CU_ASSERT(oscore_cbor_put_negative(&p, &rem, 0, &used) == 0);
  CU_ASSERT(oscore_cbor_put_negative(&p, &rem, INT64_MIN, &used) == 0);
  CU_ASSERT(oscore_cbor_put_simple_value(&p, &rem, 24, &used) == 0);
  CU_ASSERT(oscore_cbor_put_simple_value(&p, &rem, 31, &used) == 0);
  CU_ASSERT(p == buf && rem == sizeof(buf) && used == 0);
  CU_ASSERT(oscore_cbor_put_simple_value(&p, &rem, 32, &used) == 1);
  CU_ASSERT(used == 2);
  rp = buf;
  rlen = 2;
  CU_ASSERT(oscore_cbor_get_simple_value(&rp, &rlen, &simple) == 0);
  CU_ASSERT(simple == 32);
}

static void
t_cbor_decode_checked_and_eof(void) {
  static const uint8_t uint64_max_cbor[] = {
    0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
  };
  static const uint8_t neg_overflow_cbor[] = {
    0x3b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  static const uint8_t empty_bstr[] = { 0x40 };
  static const uint8_t trunc_bstr[] = { 0x45, 0x01, 0x02 };
  static const uint8_t int_item[] = { 0x01 };
  uint8_t dummy = 0;
  const uint8_t *p = &dummy;
  size_t len = 0;
  int64_t val = 42;
  uint64_t uval = 0;
  size_t slen = 0;
  uint8_t *arr = NULL;
  size_t arr_len = 0;

  /* EOF returns CBOR_INVALID_TYPE and fails all checked decoders */
  CU_ASSERT(oscore_cbor_get_next_element(&p, &len) == CBOR_INVALID_TYPE);
  CU_ASSERT(oscore_cbor_get_number(&p, &len, &val) == 1);
  CU_ASSERT(val == 42);
  CU_ASSERT(oscore_cbor_get_element_size_checked(&p, &len, &uval) == 1);
  CU_ASSERT(oscore_cbor_get_length_checked(&p, &len, &slen) == 1);
  CU_ASSERT(oscore_cbor_elem_contained(p, &len) == 0);

  /* Values outside int64_t range must fail get_number without advancing */
  p = uint64_max_cbor;
  len = sizeof(uint64_max_cbor);
  CU_ASSERT(oscore_cbor_get_number(&p, &len, &val) == 1);
  CU_ASSERT(p == uint64_max_cbor);
  CU_ASSERT(len == sizeof(uint64_max_cbor));

  p = neg_overflow_cbor;
  len = sizeof(neg_overflow_cbor);
  CU_ASSERT(oscore_cbor_get_number(&p, &len, &val) == 1);
  CU_ASSERT(p == neg_overflow_cbor);
  CU_ASSERT(len == sizeof(neg_overflow_cbor));

  /* elem_contained accurately distinguishes empty valid vs truncated bstr */
  len = sizeof(empty_bstr);
  CU_ASSERT(oscore_cbor_elem_contained(empty_bstr, &len) == 1);
  len = sizeof(trunc_bstr);
  CU_ASSERT(oscore_cbor_elem_contained(trunc_bstr, &len) == 0);

  /* get_string_array rejects non-string types and handles empty byte strings */
  p = int_item;
  len = sizeof(int_item);
  CU_ASSERT(oscore_cbor_get_string_array(&p, &len, &arr, &arr_len) == 1);
  CU_ASSERT_PTR_NULL(arr);
  CU_ASSERT(p == int_item);
  CU_ASSERT(len == sizeof(int_item));

  p = empty_bstr;
  len = sizeof(empty_bstr);
  CU_ASSERT(oscore_cbor_get_string_array(&p, &len, &arr, &arr_len) == 0);
  CU_ASSERT(arr_len == 0);
  coap_free_type(COAP_STRING, arr);
}

static void
t_cbor_caller_bounds(void) {
  cose_encrypt0_t cose[1];
  uint8_t cipher[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  uint8_t out[16];
  size_t len = 0;
  uint8_t *params;

  cose_encrypt0_init(cose);
  cose_encrypt0_set_ciphertext(cose, cipher, sizeof(cipher));
  /* Needs 1 (array) + 1 (empty bstr) + 1 (bstr hdr) + 8 (cipher) = 11 bytes */
  CU_ASSERT(cose_encrypt0_encode(cose, out, 5) == 0);
  CU_ASSERT(cose_encrypt0_encode(cose, out, 10) == 0);
  CU_ASSERT(cose_encrypt0_encode(cose, out, 11) == 11);

  params = oscore_cs_params(1, 2, &len);
  CU_ASSERT_PTR_NOT_NULL(params);
  CU_ASSERT(len == 6);
  coap_free_type(COAP_STRING, params);

  params = oscore_cs_key_params(COSE_CURVE_ED25519, 1, &len);
  CU_ASSERT_PTR_NOT_NULL(params);
  CU_ASSERT(len == 3);
  coap_free_type(COAP_STRING, params);

#if COAP_OSCORE_GROUP_SUPPORT
  {
    uint8_t sig_buf[64];
    uint8_t aad[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
    CU_ASSERT(oscore_prepare_sig_structure(sig_buf, 10, aad, sizeof(aad),
                                           cipher, sizeof(cipher)) == 0);
    CU_ASSERT(oscore_prepare_sig_structure(sig_buf, sizeof(sig_buf),
                                           aad, sizeof(aad),
                                           cipher, sizeof(cipher)) > 0);
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
}

/*
 * Appendix B.2 CBOR wrapped kid_context must stay inside the caller's option
 * buffer.  option_buffer[offset] holds the length of the wrapped kid_context
 * and the wrapping starts at option_buffer[offset+1], so one byte less than
 * the space left at option_buffer[offset] is available to the wrapping.
 */
static void
t_oscore_option_b_2_wrap(void) {
  uint8_t option_buffer[255];
  uint8_t piv_data[1] = { 0x05 };
  uint8_t kid_context_data[251];
  uint8_t key_id_data[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
  coap_bin_const_t piv = { sizeof(piv_data), piv_data };
  coap_bin_const_t kid_context = { sizeof(kid_context_data), kid_context_data };
  coap_bin_const_t key_id = { sizeof(key_id_data), key_id_data };
  cose_encrypt0_t cose[1];
  ssize_t len;

  memset(kid_context_data, 0xa5, sizeof(kid_context_data));

  /*
   * 1 flag byte + 1 partial IV + 1 length byte + 2 CBOR header bytes +
   * 251 kid_context bytes needs 256 bytes of a 255 byte buffer.
   */
  cose_encrypt0_init(cose);
  cose_encrypt0_set_partial_iv(cose, &piv);
  cose_encrypt0_set_kid_context(cose, &kid_context);
  len = oscore_encode_option_value(option_buffer, sizeof(option_buffer), cose,
                                   0, 1);
  CU_ASSERT(len == -1);

  /* Same, with a kid that would be written at option_buffer[256] */
  cose_encrypt0_init(cose);
  cose_encrypt0_set_partial_iv(cose, &piv);
  cose_encrypt0_set_kid_context(cose, &kid_context);
  cose_encrypt0_set_key_id(cose, &key_id);
  len = oscore_encode_option_value(option_buffer, sizeof(option_buffer), cose,
                                   0, 1);
  CU_ASSERT(len == -1);

  /* A kid_context that does fit is still wrapped as before */
  kid_context.length = 8;
  cose_encrypt0_init(cose);
  cose_encrypt0_set_partial_iv(cose, &piv);
  cose_encrypt0_set_kid_context(cose, &kid_context);
  cose_encrypt0_set_key_id(cose, &key_id);
  len = oscore_encode_option_value(option_buffer, sizeof(option_buffer), cose,
                                   0, 1);
  CU_ASSERT(len == 20);
  CU_ASSERT(option_buffer[0] == 0x19);
  CU_ASSERT(option_buffer[1] == 0x05);
  CU_ASSERT(option_buffer[2] == 9);
  CU_ASSERT(option_buffer[3] == 0x48);
  CU_ASSERT(memcmp(&option_buffer[4], kid_context_data, 8) == 0);
  CU_ASSERT(memcmp(&option_buffer[12], key_id_data, 8) == 0);
}

/*
 * The Sender Key, Recipient Key and Common IV are sized from the AEAD
 * algorithm's key and nonce lengths, and oscore_generate_nonce() XORs 13
 * bytes out of the Common IV.
 */
static void
t_oscore_aead_alg_16_64_256(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"02\"\n"
      "aead_alg,text,\"AES-CCM-16-64-256\"\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;

  if (!coap_crypto_check_cipher_alg(COSE_ALGORITHM_AES_CCM_16_64_256))
    return;

  CU_ASSERT(cose_key_len(COSE_ALGORITHM_AES_CCM_16_64_256) == 32);
  CU_ASSERT(cose_nonce_len(COSE_ALGORITHM_AES_CCM_16_64_256) == 13);
  CU_ASSERT(cose_tag_len(COSE_ALGORITHM_AES_CCM_16_64_256) == 8);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->common_iv);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->sender_context->sender_key);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx->recipient_chain->recipient_key);

  CU_ASSERT(ctx->p_osc_ctx->common_iv->length == 13);
  CU_ASSERT(ctx->p_osc_ctx->sender_context->sender_key->length == 32);
  CU_ASSERT(ctx->p_osc_ctx->recipient_chain->recipient_key->length == 32);
fail:
  oscore_free_contexts(ctx);
}

static uint8_t t_oscore_sent_code;

static ssize_t
t_oscore_record_write(coap_session_t *session COAP_UNUSED,
                      const uint8_t *data, size_t datalen) {
  t_oscore_sent_code = datalen > 1 ? data[1] : 0;
  return (ssize_t)datalen;
}

static void
t_oscore_short_ciphertext_rollback(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xff, 0x61, 0x2f,
    0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68,
    0xb3, 0x82, 0x5e
  };
  static const uint8_t oscore_option[] = { 0x0a, 0x03, 0xe8 };
  static const uint8_t ciphertext[16] = { 0 };
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  oscore_recipient_ctx_t *recipient;
  coap_session_t *session = NULL;
  coap_pdu_t *incoming_pdu = NULL;
  coap_pdu_t *decrypted_pdu = NULL;
  size_t tag_len;
  size_t payload_len;
  int result;

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(ctx, oscore_conf));
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);
  recipient = ctx->p_osc_ctx->recipient_chain;
  FailIf_CU_ASSERT_PTR_NOT_NULL(recipient);
  tag_len = cose_tag_len(ctx->p_osc_ctx->aead_alg);
  CU_ASSERT(tag_len > 0 && tag_len <= sizeof(ciphertext));
  if (tag_len == 0 || tag_len > sizeof(ciphertext))
    goto fail;

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_SERVER;
  session->state = COAP_SESSION_STATE_ESTABLISHED;
  session->sock.lfunc[COAP_LAYER_SESSION].l_write = t_oscore_record_write;
  session->recipient_ctx = recipient;
  recipient->initial_state = 0;

  for (payload_len = 1; payload_len <= tag_len; payload_len++) {
    recipient->last_seq = 10;
    recipient->sliding_window = 5;
    t_oscore_sent_code = 0;
    incoming_pdu = coap_pdu_init(COAP_MESSAGE_NON, COAP_REQUEST_CODE_POST,
                                 0, COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);
    /* coap_pdu_init() leaves the token pointer unset */
    result = coap_add_token(incoming_pdu, 0, NULL) &&
             coap_add_option(incoming_pdu, COAP_OPTION_OSCORE,
                             sizeof(oscore_option), oscore_option) != 0;
    CU_ASSERT(result);
    if (!result)
      goto fail;
    result = coap_add_data(incoming_pdu, payload_len, ciphertext);
    CU_ASSERT(result);
    if (!result)
      goto fail;

    coap_lock_lock(goto fail);
    decrypted_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
    coap_lock_unlock();
    CU_ASSERT_PTR_NULL(decrypted_pdu);
    CU_ASSERT(t_oscore_sent_code == COAP_RESPONSE_CODE(400));
    CU_ASSERT(recipient->last_seq == 10);
    CU_ASSERT(recipient->sliding_window == 5);
    if (decrypted_pdu || recipient->last_seq != 10 ||
        recipient->sliding_window != 5)
      goto fail;
    coap_delete_pdu(incoming_pdu);

    incoming_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
    FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);
    result = coap_pdu_parse(COAP_PROTO_UDP, protected_coap_request,
                            sizeof(protected_coap_request), incoming_pdu);
    CU_ASSERT(result > 0);
    if (result <= 0)
      goto fail;
    coap_lock_lock(goto fail);
    decrypted_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
    coap_lock_unlock();
    FailIf_CU_ASSERT_PTR_NOT_NULL(decrypted_pdu);
    CU_ASSERT(decrypted_pdu->code == COAP_REQUEST_CODE_GET);
    CU_ASSERT(recipient->last_seq == 20);
    coap_delete_pdu(incoming_pdu);
    incoming_pdu = NULL;
    coap_delete_pdu(decrypted_pdu);
    decrypted_pdu = NULL;
  }

fail:
  coap_delete_pdu(incoming_pdu);
  coap_delete_pdu(decrypted_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
  oscore_free_contexts(ctx);
}

#if COAP_CLIENT_SUPPORT
/*
 * An ACK for a CON request whose OSCORE payload cannot be decrypted must
 * still release the NSTART slot.
 */
static void
t_oscore_decrypt_fail_nstart(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  /* 2.04 ACK, token 0x5a, empty OSCORE option, bogus ciphertext */
  uint8_t rsp[] = { 0x61, 0x44, 0x00, 0x00, 0x5a, 0x90, 0xff,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                  };
  uint8_t token = 0x5a;
  coap_context_t *l_ctx;
  coap_oscore_conf_t *oscore_conf;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  coap_mid_t mid;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20021);

  l_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  /* Something to receive the request */
  CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(l_ctx, &saddr, COAP_PROTO_UDP));
  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  l_session = coap_new_client_session_oscore(l_ctx, NULL, &saddr,
                                             COAP_PROTO_UDP, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(l_session);

  pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, l_session);
  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
  coap_add_token(pdu, 1, &token);
  mid = coap_send(l_session, pdu);
  CU_ASSERT(mid != COAP_INVALID_MID);
  CU_ASSERT(l_session->con_active == 1);
  rsp[2] = (uint8_t)(mid >> 8);
  rsp[3] = (uint8_t)mid;

  coap_lock_lock(goto fail);
  coap_handle_dgram(l_ctx, l_session, rsp, sizeof(rsp));
  coap_lock_unlock();
  CU_ASSERT(l_session->con_active == 0);

fail:
  coap_free_context(l_ctx);
}

static int t_echo_content;

static coap_response_t
t_echo_response(coap_session_t *session COAP_UNUSED,
                const coap_pdu_t *sent COAP_UNUSED,
                const coap_pdu_t *received,
                const coap_mid_t id COAP_UNUSED) {
  if (coap_pdu_get_code(received) == COAP_RESPONSE_CODE_CONTENT)
    t_echo_content++;
  return COAP_RESPONSE_OK;
}

static void
t_echo_get(coap_resource_t *resource COAP_UNUSED,
           coap_session_t *session COAP_UNUSED,
           const coap_pdu_t *request COAP_UNUSED,
           const coap_string_t *query COAP_UNUSED,
           coap_pdu_t *response) {
  coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
}

/*
 * A 4.01 with Echo (RFC8613 B.1.2) makes the client re-send the request.
 * The NSTART slot of the first request must be released exactly once, and
 * the re-sent request must go out before a request already waiting for
 * that slot, else the server's new Echo makes the re-sent one stale.
 */
static void
t_oscore_echo_nstart(void) {
  static const char c_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char s_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n"
      "rfc8613_b_1_2,bool,true\n";
  const coap_str_const_t c_conf = { sizeof(c_conf_data) - 1,
                                    (const uint8_t *)c_conf_data
                                  };
  const coap_str_const_t s_conf = { sizeof(s_conf_data) - 1,
                                    (const uint8_t *)s_conf_data
                                  };
  coap_context_t *s_ctx = NULL;
  coap_context_t *c_ctx = NULL;
  coap_oscore_conf_t *oscore_conf;
  coap_endpoint_t *endpoint;
  coap_resource_t *resource;
  coap_session_t *c_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  coap_queue_t *q;
  uint8_t token;
  int i;
  int in_flight;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20022);

  s_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_ctx);
  endpoint = coap_new_endpoint(s_ctx, &saddr, COAP_PROTO_UDP);
  FailIf_CU_ASSERT_PTR_NOT_NULL(endpoint);
  oscore_conf = coap_new_oscore_conf(s_conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(s_ctx, oscore_conf));
  resource = coap_resource_init(coap_make_str_const("x"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_register_handler(resource, COAP_REQUEST_GET, t_echo_get);
  coap_add_resource(s_ctx, resource);

  c_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(c_ctx);
  coap_register_response_handler(c_ctx, t_echo_response);
  oscore_conf = coap_new_oscore_conf(c_conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  c_session = coap_new_client_session_oscore(c_ctx, NULL, &saddr,
                                             COAP_PROTO_UDP, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(c_session);

  t_echo_content = 0;
  for (token = 1; token <= 2; token++) {
    pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, c_session);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    coap_add_token(pdu, 1, &token);
    coap_add_option(pdu, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");
    CU_ASSERT(coap_send(c_session, pdu) != COAP_INVALID_MID);
    /* As if the session was established, so the second request is delayed */
    c_session->doing_first = 0;
  }
  CU_ASSERT_PTR_NOT_NULL(c_session->delayqueue);

  for (i = 0; i < 50 && t_echo_content < 2; i++) {
    coap_io_process(s_ctx, 10);
    coap_io_process(c_ctx, 10);
    /* Every CON still awaiting its ACK holds exactly one NSTART slot */
    in_flight = 0;
    for (q = c_ctx->sendqueue; q; q = q->next) {
      if (q->session == c_session && q->pdu->type == COAP_MESSAGE_CON)
        in_flight++;
    }
    CU_ASSERT(c_session->con_active == in_flight);
  }
  CU_ASSERT(t_echo_content == 2);
  CU_ASSERT(c_session->con_active == 0);

fail:
  coap_free_context(c_ctx);
  coap_free_context(s_ctx);
}

static struct {
  coap_layer_write_t client_write;
  uint8_t original[COAP_DEFAULT_MTU];
  size_t original_len;
  uint8_t echo_request[COAP_DEFAULT_MTU];
  size_t echo_request_len;
  unsigned int client_writes;
  unsigned int duplicate_responses;
} t_echo_duplicate;

static ssize_t
iot_oscore_echo_capture_write(coap_session_t *session,
                              const uint8_t *data, size_t datalen) {
  t_echo_duplicate.client_writes++;
  if (t_echo_duplicate.client_writes == 1) {
    if (datalen > sizeof(t_echo_duplicate.original)) {
      return -1;
    }
    memcpy(t_echo_duplicate.original, data, datalen);
    t_echo_duplicate.original_len = datalen;
    return t_echo_duplicate.client_write(session, data, datalen);
  }
  if (t_echo_duplicate.client_writes == 2) {
    if (datalen > sizeof(t_echo_duplicate.echo_request)) {
      return -1;
    }
    memcpy(t_echo_duplicate.echo_request, data, datalen);
    t_echo_duplicate.echo_request_len = datalen;
    return (ssize_t)datalen;
  }
  return -1;
}

static ssize_t
iot_oscore_echo_discard_duplicate(coap_session_t *session COAP_UNUSED,
                                  const uint8_t *data COAP_UNUSED,
                                  size_t datalen) {
  t_echo_duplicate.duplicate_responses++;
  return (ssize_t)datalen;
}

static void
iot_oscore_echo_duplicate_request(void) {
  static const char client_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char server_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n"
      "rfc8613_b_1_2,bool,true\n";
  const coap_str_const_t client_conf = { sizeof(client_conf_data) - 1,
                                         (const uint8_t *)client_conf_data
                                       };
  const coap_str_const_t server_conf = { sizeof(server_conf_data) - 1,
                                         (const uint8_t *)server_conf_data
                                       };
  coap_context_t *server_ctx = NULL;
  coap_context_t *client_ctx = NULL;
  coap_oscore_conf_t *oscore_conf;
  coap_endpoint_t *endpoint;
  coap_resource_t *resource;
  coap_session_t *client = NULL;
  coap_session_t *server = NULL;
  coap_layer_write_t server_write = NULL;
  oscore_recipient_ctx_t *recipient;
  coap_address_t address;
  coap_pdu_t *request;
  coap_mid_t mid;
  uint8_t token = 1;
  uint8_t echo_value[8];
  int count;

  memset(&t_echo_duplicate, 0, sizeof(t_echo_duplicate));
  coap_address_init(&address);
  address.size = sizeof(struct sockaddr_in6);
  address.addr.sin6.sin6_family = AF_INET6;
  address.addr.sin6.sin6_addr = in6addr_loopback;
  address.addr.sin6.sin6_port = htons(20023);

  server_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx);
  endpoint = coap_new_endpoint(server_ctx, &address, COAP_PROTO_UDP);
  FailIf_CU_ASSERT_PTR_NOT_NULL(endpoint);
  oscore_conf = coap_new_oscore_conf(server_conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  if (!coap_context_oscore_server(server_ctx, oscore_conf)) {
    CU_FAIL("cannot configure server OSCORE context");
    goto fail;
  }
  recipient = server_ctx->p_osc_ctx->recipient_chain;
  FailIf_CU_ASSERT_PTR_NOT_NULL(recipient);
  resource = coap_resource_init(coap_make_str_const("x"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_register_handler(resource, COAP_REQUEST_GET, t_echo_get);
  coap_add_resource(server_ctx, resource);

  client_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(client_ctx);
  coap_register_response_handler(client_ctx, t_echo_response);
  oscore_conf = coap_new_oscore_conf(client_conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  client = coap_new_client_session_oscore(client_ctx, NULL, &address,
                                          COAP_PROTO_UDP, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(client);
  t_echo_duplicate.client_write =
      client->sock.lfunc[COAP_LAYER_SESSION].l_write;
  CU_ASSERT(t_echo_duplicate.client_write != NULL);
  if (!t_echo_duplicate.client_write) {
    goto fail;
  }
  client->sock.lfunc[COAP_LAYER_SESSION].l_write =
      iot_oscore_echo_capture_write;

  t_echo_content = 0;
  request = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, client);
  FailIf_CU_ASSERT_PTR_NOT_NULL(request);
  coap_add_token(request, 1, &token);
  coap_add_option(request, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");
  mid = coap_send(client, request);
  CU_ASSERT(mid != COAP_INVALID_MID);
  if (mid == COAP_INVALID_MID) {
    goto fail;
  }

  for (count = 0; count < 50 && !t_echo_duplicate.echo_request_len; count++) {
    coap_io_process(server_ctx, 10);
    coap_io_process(client_ctx, 10);
  }
  CU_ASSERT(t_echo_duplicate.original_len > 0);
  CU_ASSERT(t_echo_duplicate.echo_request_len > 0);
  if (!t_echo_duplicate.original_len || !t_echo_duplicate.echo_request_len) {
    goto fail;
  }
  server = endpoint->sessions;
  FailIf_CU_ASSERT_PTR_NOT_NULL(server);
  CU_ASSERT_PTR_NOT_NULL(server->last_resp_pdu);
  if (server->last_resp_pdu) {
    CU_ASSERT(server->last_resp_pdu->mid == mid);
  }
  memcpy(echo_value, recipient->echo_value, sizeof(echo_value));

  client->sock.lfunc[COAP_LAYER_SESSION].l_write =
      t_echo_duplicate.client_write;
  server_write = server->sock.lfunc[COAP_LAYER_SESSION].l_write;
  CU_ASSERT(server_write != NULL);
  if (!server_write) {
    goto fail;
  }
  server->sock.lfunc[COAP_LAYER_SESSION].l_write =
      iot_oscore_echo_discard_duplicate;
  CU_ASSERT(t_echo_duplicate.client_write(client, t_echo_duplicate.original,
                                          t_echo_duplicate.original_len) ==
            (ssize_t)t_echo_duplicate.original_len);
  for (count = 0; count < 50 && !t_echo_duplicate.duplicate_responses;
       count++) {
    coap_io_process(server_ctx, 10);
  }
  CU_ASSERT(t_echo_duplicate.duplicate_responses == 1);
  CU_ASSERT(memcmp(echo_value, recipient->echo_value, sizeof(echo_value)) == 0);
  server->sock.lfunc[COAP_LAYER_SESSION].l_write = server_write;
  server_write = NULL;

  CU_ASSERT(t_echo_duplicate.client_write(client, t_echo_duplicate.echo_request,
                                          t_echo_duplicate.echo_request_len) ==
            (ssize_t)t_echo_duplicate.echo_request_len);
  for (count = 0; count < 50 && !t_echo_content; count++) {
    coap_io_process(server_ctx, 10);
    coap_io_process(client_ctx, 10);
  }
  CU_ASSERT(t_echo_content == 1);

fail:
  if (server && server_write) {
    server->sock.lfunc[COAP_LAYER_SESSION].l_write = server_write;
  }
  if (client && t_echo_duplicate.client_write) {
    client->sock.lfunc[COAP_LAYER_SESSION].l_write =
        t_echo_duplicate.client_write;
  }
  coap_free_context(client_ctx);
  coap_free_context(server_ctx);
  return;
}

/*
 * A request queued behind the first OSCORE request must honor
 * coap_context_set_first_timeout(), not a hardcoded 5 secs.
 */
static void
t_oscore_first_wait(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_context_t *l_ctx;
  coap_oscore_conf_t *oscore_conf;
  coap_session_t *l_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  coap_tick_t before, after, wait;
  unsigned int num_sockets;
  uint8_t token;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20023);

  l_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);
  coap_context_set_first_timeout(l_ctx, 10);
  CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(l_ctx, &saddr, COAP_PROTO_UDP));
  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  l_session = coap_new_client_session_oscore(l_ctx, NULL, &saddr,
                                             COAP_PROTO_UDP, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(l_session);

  wait = COAP_FIRST_TIMEOUT_TICKS(l_session);
  CU_ASSERT(wait == 10 * COAP_TICKS_PER_SECOND);
  coap_ticks(&before);
  for (token = 1; token <= 2; token++) {
    pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, l_session);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    coap_add_token(pdu, 1, &token);
    CU_ASSERT(coap_send(l_session, pdu) != COAP_INVALID_MID);
  }
  FailIf_CU_ASSERT_PTR_NOT_NULL(l_session->doing_first_pdu);

  coap_ticks(&after);
  coap_lock_lock(goto fail);
  coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets,
                         before + 5 * COAP_TICKS_PER_SECOND);
  CU_ASSERT_PTR_NOT_NULL(l_session->doing_first_pdu);
  coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, before + wait - 1);
  CU_ASSERT_PTR_NOT_NULL(l_session->doing_first_pdu);
  coap_io_prepare_io_lkd(l_ctx, NULL, 0, &num_sockets, after + wait);
  CU_ASSERT_PTR_NULL(l_session->doing_first_pdu);
  coap_lock_unlock();

fail:
  coap_free_context(l_ctx);
}

static int t_prng_fails;

/*
 * Application provided random number generator that can be made to fail.
 * There is no way to put the default one back, so this one stays in use.
 */
static int
t_prng(void *out, size_t len) {
  uint8_t *buf = (uint8_t *)out;

  if (t_prng_fails) {
    /* What has been written before failing must not get used either */
    memset(buf, 0xff, (len + 1) / 2);
    return 0;
  }
  while (len--)
    *buf++ = (uint8_t)(rand() >> 4);
  return 1;
}

/* No Appendix B.2 client session if there is no random data for ID1 */
static void
t_oscore_no_random_id1(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "id_context,hex,\"37cbf3210017a2d3\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n"
      "rfc8613_b_2,bool,true\n";
  const coap_str_const_t conf = { sizeof(conf_data) - 1,
                                  (const uint8_t *)conf_data
                                };
  coap_context_t *l_ctx;
  coap_oscore_conf_t *oscore_conf;
  coap_session_t *l_session;
  coap_address_t saddr;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20024);

  coap_set_prng(t_prng);
  l_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(l_ctx);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  t_prng_fails = 1;
  l_session = coap_new_client_session_oscore(l_ctx, NULL, &saddr,
                                             COAP_PROTO_UDP, oscore_conf);
  t_prng_fails = 0;
  CU_ASSERT_PTR_NULL(l_session);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  l_session = coap_new_client_session_oscore(l_ctx, NULL, &saddr,
                                             COAP_PROTO_UDP, oscore_conf);
  CU_ASSERT_PTR_NOT_NULL(l_session);

fail:
  coap_free_context(l_ctx);
}

static coap_layer_write_t t_client_write;
static int t_client_writes;

static ssize_t
t_count_client_write(coap_session_t *session,
                     const uint8_t *data, size_t datalen) {
  t_client_writes++;
  return t_client_write(session, data, datalen);
}

/*
 * Do a request that needs another round trip because of the @p c_extra and
 * @p s_extra configuration, with no random data for either the server or the
 * client. It must stop there, and a new request has to work once there is
 * random data again. By then the client has done @p total_writes.
 */
static void
t_oscore_no_random(const char *c_extra, const char *s_extra,
                   int server_fails, int total_writes) {
  static const char conf_fmt[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"%s\"\n"
      "recipient_id,hex,\"%s\"\n"
      "%s";
  char conf_data[256];
  coap_str_const_t conf = { 0, (const uint8_t *)conf_data };
  coap_context_t *s_ctx = NULL;
  coap_context_t *c_ctx = NULL;
  coap_oscore_conf_t *oscore_conf;
  coap_resource_t *resource;
  coap_session_t *c_session;
  coap_address_t saddr;
  coap_pdu_t *pdu;
  uint8_t token;
  int i;

  coap_address_init(&saddr);
  saddr.size = sizeof(struct sockaddr_in6);
  saddr.addr.sin6.sin6_family = AF_INET6;
  saddr.addr.sin6.sin6_addr = in6addr_loopback;
  saddr.addr.sin6.sin6_port = htons(20025);

  coap_set_prng(t_prng);
  s_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_ctx);
  CU_ASSERT_PTR_NOT_NULL(coap_new_endpoint(s_ctx, &saddr, COAP_PROTO_UDP));
  conf.length = snprintf(conf_data, sizeof(conf_data), conf_fmt, "01", "",
                         s_extra);
  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(s_ctx, oscore_conf));
  resource = coap_resource_init(coap_make_str_const("x"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_register_handler(resource, COAP_REQUEST_GET, t_echo_get);
  coap_add_resource(s_ctx, resource);

  c_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(c_ctx);
  coap_register_response_handler(c_ctx, t_echo_response);
  conf.length = snprintf(conf_data, sizeof(conf_data), conf_fmt, "", "01",
                         c_extra);
  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  c_session = coap_new_client_session_oscore(c_ctx, NULL, &saddr,
                                             COAP_PROTO_UDP, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(c_session);
  t_client_write = c_session->sock.lfunc[COAP_LAYER_SESSION].l_write;
  c_session->sock.lfunc[COAP_LAYER_SESSION].l_write = t_count_client_write;

  t_client_writes = 0;
  t_echo_content = 0;
  for (token = 1; token <= 2; token++) {
    pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, c_session);
    FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
    coap_add_token(pdu, 1, &token);
    coap_add_option(pdu, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");
    CU_ASSERT(coap_send(c_session, pdu) != COAP_INVALID_MID);
    /* Else the second request is held back until the first timeout */
    c_session->doing_first = 0;

    for (i = 0; i < 20 && t_echo_content == 0; i++) {
      t_prng_fails = token == 1 && server_fails;
      coap_io_process(s_ctx, 10);
      t_prng_fails = token == 1 && !server_fails;
      coap_io_process(c_ctx, 10);
    }
    t_prng_fails = 0;
    if (token == 1) {
      /* Just the request, nothing in reply to a server challenge */
      CU_ASSERT(t_client_writes == 1);
      CU_ASSERT(t_echo_content == 0);
      t_echo_content = 0;
    }
  }
  CU_ASSERT(t_echo_content == 1);
  CU_ASSERT(t_client_writes == total_writes);

fail:
  coap_free_context(c_ctx);
  coap_free_context(s_ctx);
}

/*
 * No Appendix B.1.2 challenge if there is no random data for Echo.
 * The second request is then sent again with Echo.
 */
static void
t_oscore_no_random_echo(void) {
  t_oscore_no_random("", "rfc8613_b_1_2,bool,true\n", 1, 3);
}

/*
 * No Appendix B.2 server response if there is no random data for R2.
 * The second request is then sent again with R2 || R3, and with Echo.
 */
static void
t_oscore_no_random_r2(void) {
  t_oscore_no_random("rfc8613_b_2,bool,true\n", "rfc8613_b_2,bool,true\n",
                     1, 4);
}

/*
 * No Appendix B.2 second client request if there is no random data for R3.
 * The second request then uses R2 || ID1, and is sent again with Echo.
 */
static void
t_oscore_no_random_r3(void) {
  t_oscore_no_random("rfc8613_b_2,bool,true\n", "rfc8613_b_2,bool,true\n",
                     0, 3);
}

/* Appendix B.2 client and server, with the client datagrams passing by */
static struct {
  coap_context_t *s_ctx;
  coap_context_t *c_ctx;
  coap_endpoint_t *endpoint;
  coap_session_t *c_session;
  coap_address_t server;
  const char *client_id;    /* The kid of the client */
  const char *client_extra; /* More configuration for the client */
  coap_layer_write_t client_write;
  int client_writes;
  int corrupt; /* The client write to corrupt */
  int twice;   /* Every client write arrives twice */
  uint8_t request_1[COAP_DEFAULT_MTU]; /* The first client write */
  size_t request_1_len;
} t_b_2;

static ssize_t
t_b_2_write(coap_session_t *session, const uint8_t *data, size_t datalen) {
  uint8_t copy[COAP_DEFAULT_MTU];

  t_b_2.client_writes++;
  if (datalen == 0 || datalen > sizeof(copy))
    return t_b_2.client_write(session, data, datalen);
  if (t_b_2.request_1_len == 0) {
    memcpy(t_b_2.request_1, data, datalen);
    t_b_2.request_1_len = datalen;
  }
  memcpy(copy, data, datalen);
  if (t_b_2.client_writes == t_b_2.corrupt)
    copy[datalen - 1] ^= 1;
  if (t_b_2.twice)
    t_b_2.client_write(session, copy, datalen);
  return t_b_2.client_write(session, copy, datalen);
}

static coap_oscore_conf_t *
t_b_2_conf(const char *sender_id, const char *recipient_id, const char *extra) {
  char conf_data[256];
  coap_str_const_t conf = { 0, (const uint8_t *)conf_data };

  conf.length = snprintf(conf_data, sizeof(conf_data),
                         "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
                         "master_salt,hex,\"9e7ca92223786340\"\n"
                         "sender_id,hex,\"%s\"\n"
                         "recipient_id,hex,\"%s\"\n"
                         "%s", sender_id, recipient_id, extra);
  return coap_new_oscore_conf(conf, NULL, NULL, 0);
}

/* Start the client, or restart it with the address that it already has */
static int
t_b_2_start_client(void) {
  coap_address_t local;
  coap_oscore_conf_t *oscore_conf;
  int have_local = t_b_2.c_session != NULL;

  if (have_local)
    local = *coap_session_get_addr_local(t_b_2.c_session);
  coap_free_context(t_b_2.c_ctx);
  t_b_2.c_session = NULL;
  t_b_2.request_1_len = 0;
  t_b_2.c_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(t_b_2.c_ctx);
  coap_register_response_handler(t_b_2.c_ctx, t_echo_response);
  oscore_conf = t_b_2_conf(t_b_2.client_id, "01", t_b_2.client_extra);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  t_b_2.c_session = coap_new_client_session_oscore(t_b_2.c_ctx,
                                                   have_local ? &local : NULL,
                                                   &t_b_2.server,
                                                   COAP_PROTO_UDP, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(t_b_2.c_session);
  t_b_2.client_write = t_b_2.c_session->sock.lfunc[COAP_LAYER_SESSION].l_write;
  t_b_2.c_session->sock.lfunc[COAP_LAYER_SESSION].l_write = t_b_2_write;
  return 1;

fail:
  return 0;
}

static int
t_b_2_start(const char *s_extra) {
  coap_oscore_conf_t *oscore_conf;
  coap_resource_t *resource;

  memset(&t_b_2, 0, sizeof(t_b_2));
  t_b_2.client_id = "";
  t_b_2.client_extra = "rfc8613_b_2,bool,true\n";
  coap_address_init(&t_b_2.server);
  t_b_2.server.size = sizeof(struct sockaddr_in6);
  t_b_2.server.addr.sin6.sin6_family = AF_INET6;
  t_b_2.server.addr.sin6.sin6_addr = in6addr_loopback;
  t_b_2.server.addr.sin6.sin6_port = htons(20026);

  t_b_2.s_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(t_b_2.s_ctx);
  t_b_2.endpoint = coap_new_endpoint(t_b_2.s_ctx, &t_b_2.server, COAP_PROTO_UDP);
  FailIf_CU_ASSERT_PTR_NOT_NULL(t_b_2.endpoint);
  oscore_conf = t_b_2_conf("01", "", s_extra);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  CU_ASSERT(coap_context_oscore_server(t_b_2.s_ctx, oscore_conf));
  resource = coap_resource_init(coap_make_str_const("x"), 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(resource);
  coap_register_handler(resource, COAP_REQUEST_GET, t_echo_get);
  coap_add_resource(t_b_2.s_ctx, resource);
  return t_b_2_start_client();

fail:
  return 0;
}

static void
t_b_2_stop(void) {
  coap_free_context(t_b_2.c_ctx);
  coap_free_context(t_b_2.s_ctx);
}

static void
t_b_2_process(void) {
  int i;

  for (i = 0; i < 20 && t_echo_content == 0; i++) {
    coap_io_process(t_b_2.s_ctx, 10);
    coap_io_process(t_b_2.c_ctx, 10);
  }
  /* Else the next request is held back until the first timeout */
  t_b_2.c_session->doing_first = 0;
}

static void
t_b_2_send_get(coap_session_t *session, uint8_t token_id) {
  const uint8_t token[8] = { token_id };
  coap_pdu_t *pdu;

  t_echo_content = 0;
  t_b_2.client_writes = 0;
  pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
  coap_add_token(pdu, sizeof(token), token);
  coap_add_option(pdu, COAP_OPTION_URI_PATH, 1, (const uint8_t *)"x");
  CU_ASSERT(coap_send(session, pdu) != COAP_INVALID_MID);
fail:
  return;
}

/* Returns 1 if there is a response to a request, that took @p writes */
static int
t_b_2_get(uint8_t token_id, int writes) {
  t_b_2_send_get(t_b_2.c_session, token_id);
  t_b_2_process();
  return t_echo_content == 1 && t_b_2.client_writes == writes;
}

/* Number of Security Contexts that the server has */
static int
t_b_2_contexts(void) {
  const oscore_ctx_t *osc_ctx = t_b_2.s_ctx->p_osc_ctx;
  int count = 0;

  if (osc_ctx) {
    do {
      count++;
      osc_ctx = osc_ctx->next;
    } while (osc_ctx != t_b_2.s_ctx->p_osc_ctx);
  }
  return count;
}

/* As if the message was received from the peer of the session */
static void
t_b_2_receive(coap_session_t *session, uint8_t *data, size_t datalen) {
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  coap_lock_lock(goto fail);
  coap_handle_dgram(session->context, session, data, datalen);
  coap_lock_unlock();
fail:
  return;
}

/*
 * A request, and a response to the request with token_id 1. The kid context
 * is a CBOR bstr with 8 times 0x55, and neither of them verifies.
 */
static uint8_t t_b_2_bad_request[] = {
  0x51, COAP_REQUEST_CODE_POST, 0x12, 0x34, 0x77,
  0x9c, 0x19, 0x00, 0x09, 0x48, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
  0xff, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9
};
static uint8_t t_b_2_bad_response[] = {
  0x58, COAP_RESPONSE_CODE(204), 0x12, 0x34, 0x01, 0, 0, 0, 0, 0, 0, 0,
  0x9b, 0x10, 0x09, 0x48, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
  0xff, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9
};

/*
 * RFC8613 Appendix B.2: "If verification fails in any step, the endpoint
 * stops processing that message", and it is the request verified in step 4
 * that replaces the previous Security Context. So, neither a request that
 * does not verify nor an old request #1 may affect the client that already
 * has a Security Context with the server.
 */
static void
t_b_2_established(const char *s_extra, int first_writes) {
  uint8_t token_id = 1;
  int contexts;
  int i;

  if (!t_b_2_start(s_extra))
    goto fail;
  CU_ASSERT(t_b_2_get(token_id++, first_writes));
  CU_ASSERT(t_b_2_get(token_id++, 1));
  contexts = t_b_2_contexts();
  FailIf_CU_ASSERT_PTR_NOT_NULL(t_b_2.endpoint->sessions);

  /* Step 2, not verified */
  for (i = 0; i < 3; i++) {
    t_b_2_receive(t_b_2.endpoint->sessions,
                  t_b_2_bad_request, sizeof(t_b_2_bad_request));
  }
  CU_ASSERT(t_b_2_contexts() == contexts);
  CU_ASSERT(t_b_2_get(token_id++, 1));

  /* Step 2, verified, but there is not going to be a step 4 */
  for (i = 0; i < 3; i++) {
    /* With the same message ID it would be a retransmission */
    t_b_2.request_1[3]++;
    t_b_2_receive(t_b_2.endpoint->sessions,
                  t_b_2.request_1, t_b_2.request_1_len);
  }
  CU_ASSERT(t_b_2_contexts() <= contexts + 1);
  CU_ASSERT(t_b_2_get(token_id++, 1));

  /* The client restarts, which the server has to follow */
  for (i = 0; i < 2; i++) {
    if (!t_b_2_start_client())
      goto fail;
    CU_ASSERT(t_b_2_get(token_id++, first_writes));
    CU_ASSERT(t_b_2_get(token_id++, 1));
    CU_ASSERT(t_b_2_get(token_id++, 1));
  }

fail:
  t_b_2_stop();
}

static void
t_oscore_b_2_established(void) {
  /* rfc8613_b_1_2 is true by default, which adds the round trip for Echo */
  t_b_2_established("rfc8613_b_2,bool,true\n", 3);
  t_b_2_established("rfc8613_b_2,bool,true\nrfc8613_b_1_2,bool,false\n", 2);
}

/*
 * RFC8613 Appendix B.2 step 2 and step 4 at the server. The ID Context of
 * request #2 has to start with the R2 that was sent, else it is not known to
 * be a response to it.
 */
static void
t_oscore_b_2_server(void) {
  static const uint8_t other_id[16] = { 0 };
  coap_session_t *s_session;
  coap_bin_const_t *id_context;
  uint64_t r2;

  if (!t_b_2_start("rfc8613_b_2,bool,true\nrfc8613_b_1_2,bool,false\n"))
    goto fail;

  /* Step 2, not verified: no new Security Context */
  t_b_2.corrupt = 1;
  CU_ASSERT(!t_b_2_get(1, 1));
  CU_ASSERT(t_b_2.client_writes == 1);
  CU_ASSERT(t_b_2_contexts() == 1);
  s_session = t_b_2.endpoint->sessions;
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_session);
  CU_ASSERT(s_session->oscore_r2 == 0);

  /* Step 4, not verified: ID Context is still R2 || ID1 */
  t_b_2.corrupt = 2;
  CU_ASSERT(!t_b_2_get(2, 2));
  CU_ASSERT(t_b_2.client_writes == 2);
  CU_ASSERT(t_b_2_contexts() == 2);
  r2 = s_session->oscore_r2;
  CU_ASSERT(r2 != 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_session->recipient_ctx);
  id_context = s_session->recipient_ctx->osc_ctx->id_context;
  FailIf_CU_ASSERT_PTR_NOT_NULL(id_context);
  CU_ASSERT(id_context->length == 16);
  CU_ASSERT(memcmp(id_context->s, &r2, sizeof(r2)) == 0);
  CU_ASSERT(!coap_binary_equal(id_context,
                               t_b_2.c_session->recipient_ctx->osc_ctx->id_context));

  /* Step 4, with the same R2 || R3 */
  t_b_2.corrupt = 0;
  CU_ASSERT(t_b_2_get(3, 1));

  /* An ID Context that does not start with R2: another R2 has to be sent */
  id_context = coap_new_bin_const(other_id, sizeof(other_id));
  FailIf_CU_ASSERT_PTR_NOT_NULL(id_context);
  oscore_update_ctx(t_b_2.c_session->recipient_ctx->osc_ctx, id_context);
  t_b_2.c_session->b_2_step = COAP_OSCORE_B_2_STEP_1;
  CU_ASSERT(t_b_2_get(4, 2));

fail:
  t_b_2_stop();
}

/*
 * RFC8613 Appendix B.2 step 3 at the client. A response that does not verify
 * must not change the ID Context.
 */
static void
t_oscore_b_2_client(void) {
  coap_bin_const_t *id_context;
  coap_bin_const_t *id_1 = NULL;

  if (!t_b_2_start("rfc8613_b_2,bool,true\n"))
    goto fail;

  /* The server does not get to see this request */
  t_b_2_send_get(t_b_2.c_session, 1);
  id_context = t_b_2.c_session->recipient_ctx->osc_ctx->id_context;
  id_1 = coap_new_bin_const(id_context->s, id_context->length);
  FailIf_CU_ASSERT_PTR_NOT_NULL(id_1);
  t_b_2_receive(t_b_2.c_session,
                t_b_2_bad_response, sizeof(t_b_2_bad_response));
  CU_ASSERT(t_echo_content == 0);
  CU_ASSERT(coap_binary_equal(t_b_2.c_session->recipient_ctx->osc_ctx->id_context,
                              id_1));
  CU_ASSERT(t_b_2.c_session->b_2_step == COAP_OSCORE_B_2_STEP_1);

fail:
  coap_delete_bin_const(id_1);
  t_b_2_stop();
}

/*
 * With a round trip that takes longer than the ACK timeout, the server gets
 * request #1 again. The R2 that is already on its way has to stay valid.
 */
static void
t_oscore_b_2_retransmit(void) {
  if (!t_b_2_start("rfc8613_b_2,bool,true\n"))
    goto fail;
  t_b_2.twice = 1;
  CU_ASSERT(t_b_2_get(1, 3));
  CU_ASSERT(t_b_2_contexts() == 2);
  CU_ASSERT(t_b_2_get(2, 1));

fail:
  t_b_2_stop();
}

static coap_oscore_conf_t *
t_b_2_find_handler(const coap_session_t *session COAP_UNUSED,
                   const coap_bin_const_t *rcpkey_id COAP_UNUSED,
                   const coap_bin_const_t *ctxkey_id) {
  return ctxkey_id ? NULL : t_b_2_conf("01", "", "rfc8613_b_2,bool,true\n");
}

/*
 * The application provides the Security Context of the server, which is then
 * the one of the session when response #1 is sent.
 */
static void
t_oscore_b_2_find_handler(void) {
  if (!t_b_2_start("rfc8613_b_2,bool,true\n"))
    goto fail;
  oscore_free_contexts(t_b_2.s_ctx);
  coap_oscore_register_external_handlers(t_b_2.s_ctx, t_b_2_find_handler, NULL);
  CU_ASSERT(t_b_2_get(1, 3));
  CU_ASSERT(t_b_2_get(2, 1));

fail:
  t_b_2_stop();
}

/*
 * Another client can turn up at the same address. The Security Context of the
 * first client has to stay, as that client may come back from elsewhere. But
 * old requests #1 of the two, whatever the order, may only leave one behind.
 */
static void
t_oscore_b_2_two_clients(void) {
  const coap_bin_const_t kid_1 = { 0, NULL };
  uint8_t request_1[COAP_DEFAULT_MTU];
  size_t request_1_len;
  coap_bin_const_t *id_context;
  coap_bin_const_t *id_1 = NULL;
  oscore_recipient_ctx_t *rcp_ctx;
  int contexts;
  int i;

  if (!t_b_2_start("recipient_id,hex,\"02\"\nrfc8613_b_2,bool,true\n"))
    goto fail;
  CU_ASSERT(t_b_2_get(1, 3));
  id_context = t_b_2.c_session->recipient_ctx->osc_ctx->id_context;
  id_1 = coap_new_bin_const(id_context->s, id_context->length);
  FailIf_CU_ASSERT_PTR_NOT_NULL(id_1);
  request_1_len = t_b_2.request_1_len;
  memcpy(request_1, t_b_2.request_1, request_1_len);

  t_b_2.client_id = "02";
  if (!t_b_2_start_client())
    goto fail;
  CU_ASSERT(t_b_2_get(2, 3));
  CU_ASSERT(t_b_2_get(3, 1));
  CU_ASSERT(oscore_find_context_in_ram(t_b_2.s_ctx, kid_1, id_1, NULL,
                                       &rcp_ctx) != NULL);

  contexts = t_b_2_contexts();
  for (i = 0; i < 3; i++) {
    /* With the same message ID it would be a retransmission */
    request_1[3]++;
    t_b_2_receive(t_b_2.endpoint->sessions, request_1, request_1_len);
    t_b_2.request_1[3]++;
    t_b_2_receive(t_b_2.endpoint->sessions,
                  t_b_2.request_1, t_b_2.request_1_len);
  }
  CU_ASSERT(t_b_2_contexts() == contexts + 1);
  CU_ASSERT(t_b_2_get(4, 1));

fail:
  coap_delete_bin_const(id_1);
  t_b_2_stop();
}

/*
 * A request of the server that is still outstanding when the client restarts
 * is the last user of the Security Context that has been replaced.
 */
static void
t_oscore_b_2_server_request(void) {
  coap_session_t *s_session;

  if (!t_b_2_start("rfc8613_b_2,bool,true\n"))
    goto fail;
  CU_ASSERT(t_b_2_get(2, 3));
  s_session = t_b_2.endpoint->sessions;
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_session);
  t_b_2_send_get(s_session, 1);
  if (!t_b_2_start_client())
    goto fail;
  CU_ASSERT(t_b_2_get(3, 3));

  /* Step 2, for which there is not going to be a step 4 */
  t_b_2_receive(s_session, t_b_2.request_1, t_b_2.request_1_len);
  CU_ASSERT(s_session->b_2_step == COAP_OSCORE_B_2_STEP_2);
  CU_ASSERT_PTR_NOT_NULL(s_session->associations);
  t_b_2_receive(s_session, t_b_2_bad_response, sizeof(t_b_2_bad_response));
  CU_ASSERT(s_session->b_2_step == COAP_OSCORE_B_2_STEP_2);
  CU_ASSERT_PTR_NULL(s_session->associations);
  CU_ASSERT(t_b_2_get(4, 1));

fail:
  t_b_2_stop();
}

/*
 * A response cannot be the one of step 2 if there is no ID Context, as in the
 * session with a client that does not use Appendix B.2.
 */
static void
t_oscore_b_2_no_id_context(void) {
  uint8_t request_1[COAP_DEFAULT_MTU];
  size_t request_1_len;
  coap_session_t *s_session = NULL;
  coap_session_t *session;
  coap_session_t *tmp;
  int i;

  if (!t_b_2_start("rfc8613_b_2,bool,true\n"))
    goto fail;
  CU_ASSERT(t_b_2_get(2, 3));
  request_1_len = t_b_2.request_1_len;
  memcpy(request_1, t_b_2.request_1, request_1_len);

  /* Without Appendix B.2, and from another port */
  coap_free_context(t_b_2.c_ctx);
  t_b_2.c_ctx = NULL;
  t_b_2.c_session = NULL;
  t_b_2.client_extra = "";
  if (!t_b_2_start_client())
    goto fail;
  CU_ASSERT(t_b_2_get(3, 2));
  SESSIONS_ITER(t_b_2.endpoint->sessions, session, tmp) {
    if (session->recipient_ctx && !session->recipient_ctx->osc_ctx->id_context)
      s_session = session;
  }
  FailIf_CU_ASSERT_PTR_NOT_NULL(s_session);

  /* Step 2, not verified and then verified, each followed by a response */
  for (i = 0; i < 2; i++) {
    t_b_2_send_get(s_session, 1);
    if (i == 0)
      t_b_2_receive(s_session, t_b_2_bad_request, sizeof(t_b_2_bad_request));
    else
      t_b_2_receive(s_session, request_1, request_1_len);
    CU_ASSERT_PTR_NOT_NULL(s_session->associations);
    t_b_2_receive(s_session, t_b_2_bad_response, sizeof(t_b_2_bad_response));
    CU_ASSERT_PTR_NULL(s_session->associations);
    CU_ASSERT_PTR_NULL(s_session->recipient_ctx->osc_ctx->id_context);
  }

fail:
  t_b_2_stop();
}
#endif /* COAP_CLIENT_SUPPORT */

/*
 * RFC8613 4.1 makes an option that is unknown to the endpoint Class E, so
 * RFC8613 8.2 Step 1 has to discard an Outer instance of it.
 */
static void
t_oscore_outer_unknown_option(void) {
  static const char conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  /*
   * The C.4 protected request with an extra Outer option 24 (elective,
   * safe to forward, not known to libcoap) carrying 0xaa added after the
   * OSCORE option.  The ciphertext is unchanged as Outer options are not
   * part of the AAD.
   */
  static const uint8_t protected_coap_request[] = {
    0x44, 0x02, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x62, 0x09, 0x14, 0xd1, 0x02, 0xaa,
    0xff, 0x61, 0x2f, 0x10, 0x92, 0xf1, 0x77, 0x6f,
    0x1c, 0x16, 0x68, 0xb3, 0x82, 0x5e
  };
  static const uint8_t unprotected_coap_request[] = {
    0x44, 0x01, 0x5d, 0x1f, 0x00, 0x00, 0x39, 0x74,
    0x39, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x83, 0x74, 0x76, 0x31
  };
  const coap_str_const_t conf = { sizeof(conf_data)-1,
                                  (const uint8_t *)conf_data
                                };
  coap_oscore_conf_t *oscore_conf;
  coap_opt_iterator_t opt_iter;
  int result;
  coap_pdu_t *incoming_pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
  coap_pdu_t *osc_pdu = NULL;
  coap_session_t *session = NULL;

  FailIf_CU_ASSERT_PTR_NOT_NULL(incoming_pdu);

  oscore_conf = coap_new_oscore_conf(conf, NULL, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  result = coap_pdu_parse(COAP_PROTO_UDP, protected_coap_request,
                          sizeof(protected_coap_request), incoming_pdu);
  CU_ASSERT(result > 0);
  CU_ASSERT_PTR_NOT_NULL(coap_check_option(incoming_pdu, 24, &opt_iter));

  session = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(session);
  memset(session, 0, sizeof(coap_session_t));
  session->context = ctx;
  session->proto = COAP_PROTO_UDP;
  session->type = COAP_SESSION_TYPE_SERVER;
  session->recipient_ctx = ctx->p_osc_ctx->recipient_chain;
  session->recipient_ctx->initial_state = 0;

  osc_pdu = coap_oscore_decrypt_pdu(session, incoming_pdu);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
  /* Option 24 came in unprotected, so it must not be in the request */
  CU_ASSERT_PTR_NULL(coap_check_option(osc_pdu, 24, &opt_iter));
  result = coap_pdu_encode_header(osc_pdu, session->proto);
  CU_ASSERT(result != 0);
  CU_ASSERT(osc_pdu->hdr_size + osc_pdu->used_size ==
            sizeof(unprotected_coap_request));
  result = memcmp(&osc_pdu->token[-osc_pdu->hdr_size],
                  unprotected_coap_request,
                  osc_pdu->hdr_size + osc_pdu->used_size);
  CU_ASSERT(result == 0);

fail:
  oscore_free_contexts(ctx);
  coap_delete_pdu(incoming_pdu);
  coap_delete_pdu(osc_pdu);
  oscore_delete_server_associations(session);
  coap_free(session);
}

/*
 * An option registered with coap_register_option_is_oscore_e() is Class E, so
 * it has to be carried in the Inner message and not in the Outer one.
 */
static void
t_oscore_registered_e_option(void) {
  static const char client_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"\"\n"
      "recipient_id,hex,\"01\"\n";
  static const char server_conf_data[] =
      "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
      "master_salt,hex,\"9e7ca92223786340\"\n"
      "sender_id,hex,\"01\"\n"
      "recipient_id,hex,\"\"\n";
  static const uint8_t token[] = { 0x39, 0x74 };
  static const uint8_t opt_value[] = { 0xaa };
  const coap_str_const_t client_conf = { sizeof(client_conf_data)-1,
                                         (const uint8_t *)client_conf_data
                                       };
  const coap_str_const_t server_conf = { sizeof(server_conf_data)-1,
                                         (const uint8_t *)server_conf_data
                                       };
  coap_oscore_conf_t *oscore_conf;
  coap_context_t *server_ctx = NULL;
  coap_session_t *client = NULL;
  coap_session_t *server = NULL;
  coap_pdu_t *pdu = NULL;
  coap_pdu_t *osc_pdu = NULL;
  coap_pdu_t *plain_pdu = NULL;
  coap_opt_iterator_t opt_iter;
  coap_opt_t *option;

  oscore_conf = coap_new_oscore_conf(client_conf, NULL, NULL, 20);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(ctx->p_osc_ctx);

  server_ctx = coap_new_context(NULL);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx);
  oscore_conf = coap_new_oscore_conf(server_conf, NULL, NULL, 100);
  FailIf_CU_ASSERT_PTR_NOT_NULL(oscore_conf);
  coap_context_oscore_server(server_ctx, oscore_conf);
  FailIf_CU_ASSERT_PTR_NOT_NULL(server_ctx->p_osc_ctx);

  /* Option 24 is not known to libcoap, both ends make it Class E */
  coap_register_option_is_oscore_e(ctx, 24);
  coap_register_option_is_oscore_e(server_ctx, 24);

  client = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(client);
  memset(client, 0, sizeof(coap_session_t));
  client->context = ctx;
  client->proto = COAP_PROTO_UDP;
  client->type = COAP_SESSION_TYPE_CLIENT;
  client->recipient_ctx = ctx->p_osc_ctx->recipient_chain;

  server = coap_malloc_type(COAP_SESSION, sizeof(coap_session_t));
  FailIf_CU_ASSERT_PTR_NOT_NULL(server);
  memset(server, 0, sizeof(coap_session_t));
  server->context = server_ctx;
  server->proto = COAP_PROTO_UDP;
  server->type = COAP_SESSION_TYPE_SERVER;
  server->recipient_ctx = server_ctx->p_osc_ctx->recipient_chain;
  server->recipient_ctx->initial_state = 0;

  pdu = coap_pdu_init(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, 1,
                      COAP_DEFAULT_MTU);
  FailIf_CU_ASSERT_PTR_NOT_NULL(pdu);
  CU_ASSERT(coap_add_token(pdu, sizeof(token), token));
  CU_ASSERT(coap_add_option(pdu, 24, sizeof(opt_value), opt_value));

  osc_pdu = coap_oscore_new_pdu_encrypted(client, pdu, NULL, 0);
  FailIf_CU_ASSERT_PTR_NOT_NULL(osc_pdu);
  /* Not sent in the clear */
  CU_ASSERT_PTR_NULL(coap_check_option(osc_pdu, 24, &opt_iter));

  coap_lock_lock(goto fail);
  plain_pdu = coap_oscore_decrypt_pdu(server, osc_pdu);
  coap_lock_unlock();
  FailIf_CU_ASSERT_PTR_NOT_NULL(plain_pdu);
  /* Came across as an Inner option */
  option = coap_check_option(plain_pdu, 24, &opt_iter);
  FailIf_CU_ASSERT_PTR_NOT_NULL(option);
  CU_ASSERT(coap_opt_length(option) == sizeof(opt_value));
  CU_ASSERT(memcmp(coap_opt_value(option), opt_value,
                   sizeof(opt_value)) == 0);

fail:
  coap_delete_pdu(pdu);
  coap_delete_pdu(osc_pdu);
  coap_delete_pdu(plain_pdu);
  oscore_delete_server_associations(client);
  coap_free(client);
  oscore_delete_server_associations(server);
  coap_free(server);
  oscore_free_contexts(ctx);
  coap_free_context(server_ctx);
}

/************************************************************************
 ** initialization
 ************************************************************************/

static int
t_oscore_tests_create(void) {
  ctx = coap_new_context(NULL);

  return (ctx == NULL);
}

static int
t_oscore_tests_remove(void) {
  coap_free_context(ctx);
  return 0;
}

CU_pSuite
t_init_oscore_tests(void) {
  CU_pSuite suite[5];

  suite[0] = CU_add_suite("RFC8613 Appendix C OSCORE tests",
                          t_oscore_tests_create, t_oscore_tests_remove);
  if (!suite[0]) {                        /* signal error */
    fprintf(stderr, "W: cannot add OSCORE test suite (%s)\n",
            CU_get_error_msg());

    return NULL;
  }

#define OSCORE_TEST(n)                                  \
  if (!CU_add_test(suite[0], #n, n)) {                  \
    fprintf(stderr, "W: cannot add OSCORE test (%s)\n", \
            CU_get_error_msg());                        \
  }

  if (coap_oscore_is_supported()) {
    OSCORE_TEST(t_oscore_c_1_1);
    OSCORE_TEST(t_oscore_c_1_2);
    OSCORE_TEST(t_oscore_c_2_1);
    OSCORE_TEST(t_oscore_c_2_2);
    OSCORE_TEST(t_oscore_c_3_1);
    OSCORE_TEST(t_oscore_c_3_2);
    OSCORE_TEST(t_oscore_c_4);
    OSCORE_TEST(t_oscore_c_5);
    OSCORE_TEST(t_oscore_c_6);
    OSCORE_TEST(t_oscore_c_7);
    OSCORE_TEST(t_oscore_c_7_2);
    OSCORE_TEST(t_oscore_c_8);
    OSCORE_TEST(t_oscore_c_8_2);
    OSCORE_TEST(t_oscore_observe_piv);
    OSCORE_TEST(t_oscore_observe_renew_token);
    OSCORE_TEST(t_oscore_observe_cancel);
#if COAP_CLIENT_SUPPORT
    OSCORE_TEST(t_oscore_observe_rst);
#endif /* COAP_CLIENT_SUPPORT */
    OSCORE_TEST(t_oscore_short_ciphertext_rollback);
    OSCORE_TEST(t_oscore_outer_unknown_option);
    OSCORE_TEST(t_oscore_registered_e_option);

    OSCORE_TEST(t_convert_1);

    OSCORE_TEST(t_ref_1);
    OSCORE_TEST(t_ref_2);
    OSCORE_TEST(t_ref_3);

    OSCORE_TEST(t_find_1);
    OSCORE_TEST(t_find_2);
    OSCORE_TEST(t_find_ram_reuse);
    OSCORE_TEST(t_find_3);
    OSCORE_TEST(t_find_4);
#if COAP_WITH_OBSERVE_PERSIST
    OSCORE_TEST(t_oscore_persist_observe);
#endif /* COAP_WITH_OBSERVE_PERSIST */

    OSCORE_TEST(t_replay_roll_back);

    OSCORE_TEST(t_rcp_state_basic);
    OSCORE_TEST(t_rcp_state_max_64bit);
    OSCORE_TEST(t_rcp_state_only_last_seq);
    OSCORE_TEST(t_rcp_state_only_sliding_window);
    OSCORE_TEST(t_rcp_state_no_state);
    OSCORE_TEST(t_rcp_state_before_recipient_id);
    OSCORE_TEST(t_rcp_state_multi_recipient);

    OSCORE_TEST(t_rcp_state_complex_basic);
    OSCORE_TEST(t_rcp_state_complex_only_last_seq);

    OSCORE_TEST(t_propagate_flat);
    OSCORE_TEST(t_propagate_complex);
    OSCORE_TEST(t_propagate_no_state);

    OSCORE_TEST(t_cbor_large_container_count);
    OSCORE_TEST(t_cbor_large_value);
#if COAP_OSCORE_GROUP_SUPPORT
    OSCORE_TEST(t_oscore_group_external_aad);
    OSCORE_TEST(t_oscore_sig_structure_large);
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    OSCORE_TEST(t_cbor_strip_truncated_and_depth);
    OSCORE_TEST(t_cbor_put_sequence);
    OSCORE_TEST(t_cbor_put_bounds_and_edge_cases);
    OSCORE_TEST(t_cbor_decode_checked_and_eof);
    OSCORE_TEST(t_cbor_caller_bounds);

    OSCORE_TEST(t_oscore_option_b_2_wrap);
    OSCORE_TEST(t_oscore_aead_alg_16_64_256);
    OSCORE_TEST(t_find_empty_id_context);
    OSCORE_TEST(t_oscore_build_key_fail);
#if COAP_OSCORE_GROUP_SUPPORT
    OSCORE_TEST(t_oscore_pairwise_key_fail);
#endif /* COAP_OSCORE_GROUP_SUPPORT */
#if COAP_CLIENT_SUPPORT
    OSCORE_TEST(t_oscore_decrypt_fail_nstart);
    OSCORE_TEST(t_oscore_echo_nstart);
    OSCORE_TEST(iot_oscore_echo_duplicate_request);
    OSCORE_TEST(t_oscore_first_wait);
    OSCORE_TEST(t_oscore_no_random_id1);
    OSCORE_TEST(t_oscore_no_random_echo);
    OSCORE_TEST(t_oscore_no_random_r2);
    OSCORE_TEST(t_oscore_no_random_r3);
    OSCORE_TEST(t_oscore_b_2_established);
    OSCORE_TEST(t_oscore_b_2_server);
    OSCORE_TEST(t_oscore_b_2_client);
    OSCORE_TEST(t_oscore_b_2_retransmit);
    OSCORE_TEST(t_oscore_b_2_find_handler);
    OSCORE_TEST(t_oscore_b_2_two_clients);
    OSCORE_TEST(t_oscore_b_2_server_request);
    OSCORE_TEST(t_oscore_b_2_no_id_context);
#endif /* COAP_CLIENT_SUPPORT */
  }

  return suite[0];
}

#else /* COAP_OSCORE_SUPPORT && COAP_SERVER_SUPPORT  */

#ifdef __clang__
/* Make compilers happy that do not like empty modules. As this function is
 * never used, we ignore -Wunused-function at the end of compiling this file
 */
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
static inline void
dummy(void) {
}

#endif /* COAP_OSCORE_SUPPORT && COAP_SERVER_SUPPORT  */
