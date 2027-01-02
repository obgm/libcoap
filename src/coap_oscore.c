/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */

/*
 * coap_oscore.c -- Object Security for Constrained RESTful Environments
 *                  (OSCORE) support for libcoap
 *
 * Copyright (C) 2019-2021 Olaf Bergmann <bergmann@tzi.org>
 * Copyright (C) 2021-2027 Jon Shallow <supjps-libcoap@jpshallow.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This file is part of the CoAP library libcoap. Please see README for terms
 * of use.
 */

/**
 * @file coap_oscore.c
 * @brief CoAP OSCORE handling
 */

#include "coap3/coap_libcoap_build.h"

#if COAP_OSCORE_SUPPORT
#include <ctype.h>

/*
 * RFC 10021 Section 3.4: the Group OSCORE external_aad carries the sender's
 * and the Group Manager's authentication credentials (e.g. 118 B + 124 B CCS),
 * the kid context twice and the OSCORE option, so it does not fit the RFC 8613
 * sized buffers.
 */
#define E_AAD_BUF_LEN 512 /* length of external_aad_buffer */
#define AAD_BUF_LEN (E_AAD_BUF_LEN + 32) /* length of aad_buffer */

static oscore_ctx_t *coap_oscore_init(coap_context_t *c_context,
                                      coap_oscore_conf_t *oscore_conf);

#if COAP_CLIENT_SUPPORT

int
coap_oscore_initiate(coap_session_t *session, coap_oscore_conf_t *oscore_conf) {
  if (oscore_conf) {
    oscore_ctx_t *osc_ctx;

    if (oscore_conf->recipient_chain == NULL) {
      coap_log_warn("OSCORE: Recipient ID must be defined for a client\n");
      coap_delete_oscore_conf(oscore_conf);
      return 0;
    }
    if (oscore_conf->rfc8613_b_2) {
      /* Need to replace id_context with random value */
      coap_binary_t *id_context = coap_new_binary(8);

      if (id_context == NULL) {
        coap_delete_oscore_conf(oscore_conf);
        return 0;
      }
      if (!coap_prng_lkd(id_context->s, id_context->length)) {
        coap_log_warn("OSCORE: No random data for ID1\n");
        coap_delete_binary(id_context);
        coap_delete_oscore_conf(oscore_conf);
        return 0;
      }
      coap_delete_bin_const(oscore_conf->id_context);
      oscore_conf->id_context = (coap_bin_const_t *)id_context;
      session->b_2_step = COAP_OSCORE_B_2_STEP_1;
      coap_log_oscore("Appendix B.2 client step 1 (Generated ID1)\n");
    }

    osc_ctx = coap_oscore_init(session->context, oscore_conf);
    if (osc_ctx == NULL) {
      return 0;
    }
    coap_oscore_session_set_recipient_ctx(session, osc_ctx->recipient_chain);
    session->oscore_encryption = 1;
  }
  return 1;
}

COAP_API coap_session_t *
coap_new_client_session_oscore(coap_context_t *ctx,
                               const coap_address_t *local_if,
                               const coap_address_t *server,
                               coap_proto_t proto,
                               coap_oscore_conf_t *oscore_conf) {
  coap_session_t *session;

  coap_lock_lock(return NULL);
  session = coap_new_client_session_oscore3_lkd(ctx, local_if, server, proto, oscore_conf, NULL,
                                                NULL, NULL);
  coap_lock_unlock();
  return session;
}

COAP_API coap_session_t *
coap_new_client_session_oscore3(coap_context_t *ctx,
                                const coap_address_t *local_if,
                                const coap_address_t *server,
                                coap_proto_t proto,
                                coap_oscore_conf_t *oscore_conf,
                                void *app_data,
                                coap_app_data_free_callback_t callback,
                                coap_str_const_t *ws_host) {
  coap_session_t *session;

  coap_lock_lock(return NULL);
  session = coap_new_client_session_oscore3_lkd(ctx, local_if, server, proto, oscore_conf, app_data,
                                                callback, ws_host);
  coap_lock_unlock();
  return session;
}

coap_session_t *
coap_new_client_session_oscore3_lkd(coap_context_t *ctx,
                                    const coap_address_t *local_if,
                                    const coap_address_t *server,
                                    coap_proto_t proto,
                                    coap_oscore_conf_t *oscore_conf,
                                    void *app_data,
                                    coap_app_data_free_callback_t callback,
                                    coap_str_const_t *ws_host) {
  coap_session_t *session =
      coap_new_client_session3_lkd(ctx, local_if, server, proto, app_data, callback, ws_host);

  if (!session)
    return NULL;

  if (coap_oscore_initiate(session, oscore_conf) == 0) {
    coap_session_release_lkd(session);
    return NULL;
  }
  return session;
}

COAP_API coap_session_t *
coap_new_client_session_oscore_psk(coap_context_t *ctx,
                                   const coap_address_t *local_if,
                                   const coap_address_t *server,
                                   coap_proto_t proto,
                                   coap_dtls_cpsk_t *psk_data,
                                   coap_oscore_conf_t *oscore_conf) {
  coap_session_t *session;

  coap_lock_lock(return NULL);
  session = coap_new_client_session_oscore_psk3_lkd(ctx, local_if, server, proto, psk_data,
                                                    oscore_conf, NULL, NULL, NULL);
  coap_lock_unlock();
  return session;
}

COAP_API coap_session_t *
coap_new_client_session_oscore_psk3(coap_context_t *ctx,
                                    const coap_address_t *local_if,
                                    const coap_address_t *server,
                                    coap_proto_t proto,
                                    coap_dtls_cpsk_t *psk_data,
                                    coap_oscore_conf_t *oscore_conf,
                                    void *app_data,
                                    coap_app_data_free_callback_t callback,
                                    coap_str_const_t *ws_host) {
  coap_session_t *session;

  coap_lock_lock(return NULL);
  session = coap_new_client_session_oscore_psk3_lkd(ctx, local_if, server, proto, psk_data,
                                                    oscore_conf, app_data, callback, ws_host);
  coap_lock_unlock();
  return session;
}

coap_session_t *
coap_new_client_session_oscore_psk3_lkd(coap_context_t *ctx,
                                        const coap_address_t *local_if,
                                        const coap_address_t *server,
                                        coap_proto_t proto,
                                        coap_dtls_cpsk_t *psk_data,
                                        coap_oscore_conf_t *oscore_conf,
                                        void *app_data,
                                        coap_app_data_free_callback_t callback,
                                        coap_str_const_t *ws_host) {
  coap_session_t *session;

  coap_lock_check_locked();
  session = coap_new_client_session_psk3_lkd(ctx, local_if, server, proto, psk_data,
                                             app_data, callback, ws_host);

  if (!session)
    return NULL;

  if (coap_oscore_initiate(session, oscore_conf) == 0) {
    coap_session_release_lkd(session);
    return NULL;
  }
  return session;
}

COAP_API coap_session_t *
coap_new_client_session_oscore_pki(coap_context_t *ctx,
                                   const coap_address_t *local_if,
                                   const coap_address_t *server,
                                   coap_proto_t proto,
                                   coap_dtls_pki_t *pki_data,
                                   coap_oscore_conf_t *oscore_conf) {
  coap_session_t *session;

  coap_lock_lock(return NULL);
  session = coap_new_client_session_oscore_pki3_lkd(ctx, local_if, server, proto, pki_data,
                                                    oscore_conf, NULL, NULL, NULL);
  coap_lock_unlock();
  return session;
}

COAP_API coap_session_t *
coap_new_client_session_oscore_pki3(coap_context_t *ctx,
                                    const coap_address_t *local_if,
                                    const coap_address_t *server,
                                    coap_proto_t proto,
                                    coap_dtls_pki_t *pki_data,
                                    coap_oscore_conf_t *oscore_conf,
                                    void *app_data,
                                    coap_app_data_free_callback_t callback,
                                    coap_str_const_t *ws_host) {
  coap_session_t *session;

  coap_lock_lock(return NULL);
  session = coap_new_client_session_oscore_pki3_lkd(ctx, local_if, server, proto, pki_data,
                                                    oscore_conf, app_data, callback, ws_host);
  coap_lock_unlock();
  return session;
}

coap_session_t *
coap_new_client_session_oscore_pki3_lkd(coap_context_t *ctx,
                                        const coap_address_t *local_if,
                                        const coap_address_t *server,
                                        coap_proto_t proto,
                                        coap_dtls_pki_t *pki_data,
                                        coap_oscore_conf_t *oscore_conf,
                                        void *app_data,
                                        coap_app_data_free_callback_t callback,
                                        coap_str_const_t *ws_host) {
  coap_session_t *session;

  coap_lock_check_locked();
  session = coap_new_client_session_pki3_lkd(ctx, local_if, server, proto, pki_data,
                                             app_data, callback, ws_host);

  if (!session)
    return NULL;

  if (coap_oscore_initiate(session, oscore_conf) == 0) {
    coap_session_release_lkd(session);
    return NULL;
  }
  return session;
}
#endif /* COAP_CLIENT_SUPPORT */
#if COAP_SERVER_SUPPORT

COAP_API int
coap_context_oscore_server(coap_context_t *context,
                           coap_oscore_conf_t *oscore_conf) {
  int ret;

  coap_lock_lock(return 0);
  ret = coap_context_oscore_server_lkd(context, oscore_conf);
  coap_lock_unlock();
  return ret;
}

int
coap_context_oscore_server_lkd(coap_context_t *context,
                               coap_oscore_conf_t *oscore_conf) {
  oscore_ctx_t *osc_ctx;

  coap_lock_check_locked();
  osc_ctx = coap_oscore_init(context, oscore_conf);
  /* osc_ctx already added to context->osc_ctx */
  if (osc_ctx)
    return 1;
  return 0;
}

#endif /* COAP_SERVER_SUPPORT */

int
coap_rebuild_pdu_for_proxy(coap_pdu_t *pdu) {
  coap_uri_t uri;
  coap_opt_iterator_t opt_iter;
  coap_opt_t *option;
  uint8_t option_value_buffer[15];
  coap_optlist_t *optlist_chain = NULL;

  if ((option =
           coap_check_option(pdu, COAP_OPTION_PROXY_URI, &opt_iter)) == NULL)
    return 1;

  /* Need to break down into the component parts, but keep data safe */
  memset(&uri, 0, sizeof(uri));

  if (coap_split_proxy_uri(coap_opt_value(option),
                           coap_opt_length(option),
                           &uri) < 0 || uri.scheme >= COAP_URI_SCHEME_LAST) {
    coap_log_warn("Proxy URI '%.*s' not decodable\n",
                  coap_opt_length(option),
                  (const char *)coap_opt_value(option));
    goto error;
  }
  if (!coap_remove_option(pdu, COAP_OPTION_PROXY_URI))
    goto error;

  if (!coap_insert_option(pdu,
                          COAP_OPTION_URI_HOST,
                          uri.host.length,
                          uri.host.s))
    goto error;
  if (uri.port != (coap_uri_scheme_is_secure(&uri) ? COAPS_DEFAULT_PORT : COAP_DEFAULT_PORT) &&
      !coap_insert_option(pdu,
                          COAP_OPTION_URI_PORT,
                          coap_encode_var_safe(option_value_buffer,
                                               sizeof(option_value_buffer),
                                               uri.port & 0xffff),
                          option_value_buffer))
    goto error;
  if (uri.path.length) {
    /* Add in the Uri-Path options */
    if (!coap_path_into_optlist(uri.path.s, uri.path.length, COAP_OPTION_URI_PATH,
                                &optlist_chain))
      goto error;
  }
  if (uri.query.length) {
    /* Add in the Uri-Query options */
    if (!coap_query_into_optlist(uri.query.s, uri.query.length, COAP_OPTION_URI_QUERY,
                                 &optlist_chain))
      goto error;
  }
  if (!coap_add_optlist_pdu(pdu, &optlist_chain))
    goto error;

  if (!coap_insert_option(pdu,
                          COAP_OPTION_PROXY_SCHEME,
                          strlen(coap_uri_scheme[uri.scheme].name),
                          (const uint8_t *)coap_uri_scheme[uri.scheme].name))
    goto error;

  coap_delete_optlist(optlist_chain);
  return 1;

error:
  coap_delete_optlist(optlist_chain);
  return 0;
}

static void
dump_cose(cose_encrypt0_t *cose, const char *message) {
#if COAP_MAX_LOGGING_LEVEL < _COAP_LOG_OSCORE
  (void)cose;
  (void)message;
#else /* COAP_MAX_LOGGING_LEVEL >= _COAP_LOG_OSCORE */
  if (coap_get_log_level() >= COAP_LOG_OSCORE) {
    char buffer[30];

    coap_log_oscore("%s COSE information\n", message);
    oscore_log_char_value(COAP_LOG_OSCORE, "alg",
                          cose_get_alg_name(cose->alg, buffer, sizeof(buffer)));
    oscore_log_hex_value(COAP_LOG_OSCORE, "key", &cose->key);
    oscore_log_hex_value(COAP_LOG_OSCORE, "partial_iv", &cose->partial_iv);
    oscore_log_hex_value(COAP_LOG_OSCORE, "key_id", &cose->key_id);
    oscore_log_hex_value(COAP_LOG_OSCORE, "kid_context", &cose->kid_context);
    oscore_log_hex_value(COAP_LOG_OSCORE,
                         "oscore_option",
                         &cose->oscore_option);
    oscore_log_hex_value(COAP_LOG_OSCORE, "nonce", &cose->nonce);
    oscore_log_hex_value(COAP_LOG_OSCORE, "external_aad", &cose->external_aad);
    oscore_log_hex_value(COAP_LOG_OSCORE, "aad", &cose->aad);
#if COAP_OSCORE_GROUP_SUPPORT
    oscore_log_int_value(COAP_LOG_OSCORE, "group_flag", cose->group_flag);
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  }
#endif /* COAP_MAX_LOGGING_LEVEL >= _COAP_LOG_OSCORE */
}

COAP_API coap_pdu_t *
coap_oscore_new_pdu_encrypted(coap_session_t *session,
                              coap_pdu_t *pdu,
                              coap_bin_const_t *kid_context,
                              oscore_partial_iv_t send_partial_iv) {
  coap_pdu_t *ret_pdu;

  coap_lock_lock(return NULL);
  ret_pdu = coap_oscore_new_pdu_encrypted_lkd(session, pdu, kid_context, send_partial_iv);
  coap_lock_unlock();

  return ret_pdu;
}

/*
 * Take current PDU, create a new one appropriately separated as per RFC8613
 * and then encrypt / integrity check the OSCORE data
 */
coap_pdu_t *
coap_oscore_new_pdu_encrypted_lkd(coap_session_t *session,
                                  coap_pdu_t *pdu,
                                  coap_bin_const_t *kid_context,
                                  oscore_partial_iv_t send_partial_iv) {
  uint8_t coap_request = COAP_PDU_IS_REQUEST(pdu) || COAP_PDU_IS_PING(pdu);
  coap_pdu_code_t code =
      coap_request ? COAP_REQUEST_CODE_POST : COAP_RESPONSE_CODE(204);
  coap_pdu_t *osc_pdu;
  coap_pdu_t *plain_pdu = NULL;
  coap_bin_const_t pdu_token;
  coap_opt_iterator_t opt_iter;
  coap_opt_t *option;
  uint8_t pdu_code = pdu->code;
  size_t length;
  const uint8_t *data;
  uint8_t *ciphertext_buffer = NULL;
  size_t ciphertext_len = 0;
  uint8_t aad_buffer[AAD_BUF_LEN];
  uint8_t nonce_buffer[13];
  coap_bin_const_t aad;
  coap_bin_const_t nonce;
  oscore_recipient_ctx_t *rcp_ctx;
  oscore_ctx_t *osc_ctx;
  cose_encrypt0_t cose[1];
#if COAP_OSCORE_GROUP_SUPPORT
  cose_sign1_t sign[1];
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  uint8_t group_flag = 0;
  int show_pdu = 0;
  int doing_observe = 0;
  uint32_t observe_value = 0;
  oscore_association_t *association = NULL;
  oscore_sender_ctx_t *snd_ctx;
  uint8_t external_aad_buffer[E_AAD_BUF_LEN];
  coap_bin_const_t external_aad;
  uint8_t oscore_option[255];
  ssize_t oscore_option_len;

  /* Check that OSCORE has not already been done */
  if (coap_check_option(pdu, COAP_OPTION_OSCORE, &opt_iter))
    return NULL;

  if (coap_check_option(pdu, COAP_OPTION_OBSERVE, &opt_iter))
    doing_observe = 1;

  coap_log_debug("PDU to encrypt\n");
  coap_show_pdu(COAP_LOG_DEBUG, pdu);
  osc_pdu = coap_pdu_init(pdu->type == COAP_MESSAGE_NON &&
                          session->b_2_step != COAP_OSCORE_B_2_NONE ?
                          COAP_MESSAGE_CON : pdu->type,
                          code,
                          pdu->mid,
                          pdu->used_size + coap_oscore_overhead(session, pdu) +
                          (kid_context ? kid_context->length + 1 : 0));
  if (osc_pdu == NULL)
    return NULL;

  cose_encrypt0_init(cose); /* clears cose memory */
  pdu_token = coap_pdu_get_token(pdu);
  if (coap_request) {
    /*
     * RFC8613 8.1 Step 1. Protecting the client's request
     * Get the Sender Context
     */
    rcp_ctx = session->recipient_ctx;
    if (rcp_ctx == NULL)
      goto error;
    osc_ctx = rcp_ctx->osc_ctx;
    assert(osc_ctx);
    snd_ctx = osc_ctx->sender_context;
  } else {
    /*
     * RFC8613 8.3 Step 1. Protecting the server's response
     * Get the Sender Context
     */
    association = oscore_find_association(session, &pdu_token);
    if (association == NULL)
      goto error;

    rcp_ctx = association->recipient_ctx;
    osc_ctx = rcp_ctx->osc_ctx;
    snd_ctx = osc_ctx->sender_context;
    cose_encrypt0_set_partial_iv(cose, association->partial_iv);
    cose_encrypt0_set_aad(cose, association->aad);
  }

#if COAP_OSCORE_GROUP_SUPPORT
  cose_sign1_init(sign); /* clear sign memory */
  if (rcp_ctx->mode == OSCORE_MODE_GROUP)
    group_flag = 1;

  if (rcp_ctx->mode == OSCORE_MODE_GROUP && coap_request)
    cose_encrypt0_set_alg(cose, osc_ctx->alg_group_enc);
  else
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    cose_encrypt0_set_alg(cose, osc_ctx->aead_alg);

  if (coap_request || doing_observe ||
      send_partial_iv == OSCORE_SEND_PARTIAL_IV) {
    uint8_t partial_iv_buffer[8];
    size_t partial_iv_len;
    coap_bin_const_t partial_iv;
    partial_iv_len = coap_encode_var_safe8(partial_iv_buffer,
                                           sizeof(partial_iv_buffer),
                                           snd_ctx->seq);
    if (snd_ctx->seq == 0) {
      /* Need to special case */
      partial_iv_buffer[0] = '\000';
      partial_iv_len = 1;
    }
    partial_iv.s = partial_iv_buffer;
    partial_iv.length = partial_iv_len;
    cose_encrypt0_set_partial_iv(cose, &partial_iv);
  }

  if (coap_request)
    cose_encrypt0_set_kid_context(cose, osc_ctx->id_context);

  cose_encrypt0_set_key_id(cose, snd_ctx->sender_id);

  /* nonce (needs to have sender information correctly set up) */

  if (coap_request || doing_observe ||
      send_partial_iv == OSCORE_SEND_PARTIAL_IV) {
    /*
     *  8.1 Step 3 or RFC8613 8.3.1 Step A
     * Compose the AEAD nonce
     *
     * Requires in COSE object as appropriate
     *   key_id (kid) (sender)
     *   partial_iv   (sender)
     *   common_iv    (already in osc_ctx)
     */
    nonce.s = nonce_buffer;
    nonce.length = 13;
    oscore_generate_nonce(cose, osc_ctx, nonce_buffer, 13);
    cose_encrypt0_set_nonce(cose, &nonce);
    if (!oscore_increment_sender_seq(osc_ctx))
      goto error;
    if (osc_ctx->save_seq_num_func) {
      if (osc_ctx->sender_context->seq > osc_ctx->sender_context->next_seq) {
        /* Only update at ssn_freq rate */
        osc_ctx->sender_context->next_seq += osc_ctx->ssn_freq;
        osc_ctx->save_seq_num_func(osc_ctx->sender_context->next_seq,
                                   osc_ctx->save_seq_num_func_param);
      }
    }
  } else {
    /*
     * 8.3 Step 3.
     * Use nonce from request
     */
    cose_encrypt0_set_nonce(cose, association->nonce);
  }

  /* OSCORE_option (needs to be before AAD as included in AAD if group) */

  /* cose is modified for encode option in response message */
  if (!coap_request) {
    /* no kid on response */
    cose_encrypt0_set_key_id(cose, NULL);
    if (!doing_observe && send_partial_iv == OSCORE_SEND_NO_IV)
      cose_encrypt0_set_partial_iv(cose, NULL);
  }
  if (kid_context) {
    cose_encrypt0_set_kid_context(cose, kid_context);
  }
  oscore_option_len =
      oscore_encode_option_value(oscore_option, sizeof(oscore_option), cose,
                                 group_flag,
                                 session->b_2_step != COAP_OSCORE_B_2_NONE);
  if (oscore_option_len < 0) {
    coap_log_oscore("Invalid parameters for creating OSCORE option\n");
    goto error;
  }
  if (!coap_request) {
    /* Reset what was just unset as appropriate for AAD */
    cose_encrypt0_set_key_id(cose, rcp_ctx->recipient_id);
    cose_encrypt0_set_partial_iv(cose, association->partial_iv);
  }
  if (kid_context)
    cose_encrypt0_set_kid_context(cose, osc_ctx->id_context);

  /*
   * RFC8613 8.1/8.3 Step 2(a) (5.4).
   * Compose the External AAD and then AAD
   *
   * OSCORE_option requires
   *  partial_iv                    (cose partial_iv)
   *  kid_context                   (cose kid_context)
   *  key_id                        (cose key_id)
   *  group_flag
   *
   * Non Group requires the following
   *   RFC8613 5.4
   *   oscore_version               1
   *   algorithms [
   *     aead_alg                   (osc_ctx)
   *   ]
   *   request_kid                  (request key_id using cose)
   *   request_piv                  (request partial_iv using cose)
   *   options                      (none at present)
   * Group requires the following
   *   RFCxxxx 3.4
   *   oscore_version               1
   *   algorithms [
   *     aead_alg                   (osc_ctx) (pairwise mode)
   *     alg_group_enc              (osc_ctx) (group mode)
   *     alg_signature              (osc_ctx) (group mode)
   *     alg_pairwise_key_agreement (osc_ctx) (pairwise mode)
   *   ]
   *   request_kid                  (request key_id using cose)
   *   request_piv                  (request partial_iv using cose)
   *   options                      (none at present)
   *   request_kid_context          (osc_ctx id_context)
   *   OSCORE_option                (parameter)
   *   sender_cred                  (osc_ctx sender_context credentials)
   *   gm_cred                      (osc_ctx gm_cred)
   *
   * Note: No I options at present
   */
  if (coap_request || rcp_ctx->mode != OSCORE_MODE_SINGLE ||
      send_partial_iv == OSCORE_SEND_PARTIAL_IV) {
    /* External AAD */
    external_aad.s = external_aad_buffer;
    external_aad.length = oscore_prepare_e_aad(osc_ctx,
                                               cose,
#if COAP_OSCORE_GROUP_SUPPORT
                                               oscore_option,
                                               oscore_option_len,
                                               osc_ctx->sender_context->sender_cred,
                                               rcp_ctx->mode,
#else  /* COAP_OSCORE_GROUP_SUPPORT */
                                               NULL,
                                               0,
                                               NULL,
#endif /* COAP_OSCORE_GROUP_SUPPORT */
                                               external_aad_buffer,
                                               sizeof(external_aad_buffer));
    if (external_aad.length == 0)
      goto error;
    cose_encrypt0_set_external_aad(cose, &external_aad);

    /* AAD */
    aad.s = aad_buffer;
    aad.length = oscore_prepare_aad(external_aad_buffer,
                                    external_aad.length,
                                    aad_buffer,
                                    sizeof(aad_buffer));
    if (aad.length == 0)
      goto error;
    assert(aad.length < AAD_BUF_LEN);
    cose_encrypt0_set_aad(cose, &aad);
  }

  /*
   * RFC8613 8.1/8.3 Step 2(b) (5.3).
   *
   * Set up temp plaintext pdu, the data including token, options and
   * optional payload will get encrypted as COSE ciphertext.
   */
  plain_pdu = coap_pdu_init(pdu->type,
                            pdu->code,
                            pdu->mid,
                            pdu->used_size + 1 /* pseudo-token with actual code */);
  if (plain_pdu == NULL)
    goto error;

  coap_add_token(osc_pdu, pdu_token.length, pdu_token.s);

  /* First byte of plain is real CoAP code.  Pretend it is token */
  coap_add_token(plain_pdu, 1, &pdu_code);

  /* Copy across the Outer/Inner Options to respective PDUs */
  coap_option_iterator_init(pdu, &opt_iter, COAP_OPT_ALL);
  while ((option = coap_option_next(&opt_iter))) {
    if (coap_option_filter_get(&session->context->oscore_e_options,
                               opt_iter.number) > 0) {
      /*
       * Registered by the application with
       * coap_register_option_is_oscore_e() as Class E, so Inner only.
       */
      if (!coap_insert_option(plain_pdu,
                              opt_iter.number,
                              coap_opt_length(option),
                              coap_opt_value(option)))
        goto error;
      continue;
    }
    switch ((coap_code_opt_num_t)opt_iter.number) {
    case COAP_OPTION_URI_HOST:
    case COAP_OPTION_URI_PORT:
    case COAP_OPTION_PROXY_SCHEME:
    case COAP_OPTION_HOP_LIMIT:
    case COAP_OPTION_EDHOC:
      /* Outer only */
      if (!coap_insert_option(osc_pdu,
                              opt_iter.number,
                              coap_opt_length(option),
                              coap_opt_value(option)))
        goto error;
      break;
    case COAP_OPTION_OBSERVE:
      /* Make as Outer option as-is */
      if (!coap_insert_option(osc_pdu,
                              opt_iter.number,
                              coap_opt_length(option),
                              coap_opt_value(option)))
        goto error;
      if (coap_request) {
        /* Make as Inner option (unchanged) */
        if (!coap_insert_option(plain_pdu,
                                opt_iter.number,
                                coap_opt_length(option),
                                coap_opt_value(option)))
          goto error;
        osc_pdu->code = COAP_REQUEST_CODE_FETCH;
      } else {
        /* Make as Inner option but empty */
        if (!coap_insert_option(plain_pdu, opt_iter.number, 0, NULL))
          goto error;
        osc_pdu->code = COAP_RESPONSE_CODE(205);
      }
      show_pdu = 1;
      doing_observe = 1;
      observe_value = coap_decode_var_bytes(coap_opt_value(option),
                                            coap_opt_length(option));
      break;
    case COAP_OPTION_PROXY_URI:
      /*
       * Should have already been caught by doing
       * coap_rebuild_pdu_for_proxy() before calling
       * coap_oscore_new_pdu_encrypted_lkd()
       */
      assert(0);
      break;
    case COAP_OPTION_OSCORE:
      /* Dealt with separately */
      break;
    case COAP_OPTION_IF_MATCH:
    case COAP_OPTION_ETAG:
    case COAP_OPTION_IF_NONE_MATCH:
    case COAP_OPTION_LOCATION_PATH:
    case COAP_OPTION_URI_PATH:
    case COAP_OPTION_URI_PATH_ABB:
    case COAP_OPTION_CONTENT_FORMAT:
    case COAP_OPTION_MAXAGE:
    case COAP_OPTION_URI_QUERY:
    case COAP_OPTION_ACCEPT:
    case COAP_OPTION_Q_BLOCK1:
    case COAP_OPTION_LOCATION_QUERY:
    case COAP_OPTION_BLOCK2:
    case COAP_OPTION_BLOCK1:
    case COAP_OPTION_SIZE2:
    case COAP_OPTION_Q_BLOCK2:
    case COAP_OPTION_SIZE1:
    case COAP_OPTION_NORESPONSE:
    case COAP_OPTION_ECHO:
    case COAP_OPTION_RTAG:
    default:
      /* Make as Inner option */
      if (!coap_insert_option(plain_pdu,
                              opt_iter.number,
                              coap_opt_length(option),
                              coap_opt_value(option)))
        goto error;
      break;
    }
  }
  /* Add in data to plain */
  if (coap_get_data(pdu, &length, &data)) {
    if (!coap_add_data(plain_pdu, length, data))
      goto error;
  }
  if (show_pdu) {
    coap_log_oscore("OSCORE payload\n");
    coap_show_pdu(COAP_LOG_OSCORE, plain_pdu);
  }

  /*
   * 8.1/8.3 Step 4.
   * Encrypt the COSE object.
   *
   * Requires in COSE object as appropriate
   *   alg   (already set)
   *   key   (sender key)
   *   nonce (already set)
   *   aad   (already set)
   *   plaintext
   */
  cose_encrypt0_set_key(cose, snd_ctx->sender_key);
  cose_encrypt0_set_plaintext(cose, plain_pdu->token, plain_pdu->used_size);
  dump_cose(cose, "Pre encrypt");
  ciphertext_buffer =
      coap_malloc_type(COAP_OSCORE_BUF, OSCORE_CRYPTO_BUFFER_SIZE);
  if (ciphertext_buffer == NULL)
    goto error;
  ciphertext_len = cose_encrypt0_encrypt(cose,
                                         ciphertext_buffer,
                                         plain_pdu->used_size + AES_CCM_TAG);
  if ((int)ciphertext_len <= 0) {
    coap_log_warn("OSCORE: Encryption Failure, result code: %d \n",
                  (int)ciphertext_len);
    goto error;
  }
  assert(ciphertext_len < OSCORE_CRYPTO_BUFFER_SIZE);

#if COAP_OSCORE_GROUP_SUPPORT
  if (rcp_ctx->mode == OSCORE_MODE_GROUP /* && coap_request */) {
    /* sign request message */
    size_t sign_size = snd_ctx->sender_cred->wire_sign_size;
    uint8_t *sig_buffer = NULL;
    size_t sig_len = external_aad.length + ciphertext_len + 30;
    uint8_t *keystream = coap_malloc_type(COAP_STRING, sign_size);
    uint8_t *buffer = ciphertext_buffer + ciphertext_len;

    assert(ciphertext_len + sign_size < OSCORE_CRYPTO_BUFFER_SIZE);

    if (keystream == NULL)
      goto error;
    sig_buffer = coap_malloc_type(COAP_STRING, sig_len);
    if (sig_buffer == NULL) {
      coap_free_type(COAP_STRING, keystream);
      goto error;
    }
    oscore_populate_sign(sign,
                         osc_ctx,
                         snd_ctx->sender_cred,
                         snd_ctx->my_private_key);
    sig_len = oscore_prepare_sig_structure(sig_buffer,
                                           sig_len,
                                           external_aad_buffer,
                                           external_aad.length,
                                           ciphertext_buffer,
                                           ciphertext_len);
    if (sig_len == 0) {
      coap_log_warn("OSCORE: Signature Structure Failure\n");
      coap_free_type(COAP_STRING, sig_buffer);
      coap_free_type(COAP_STRING, keystream);
      goto error;
    }
    cose_sign1_set_signature(sign,
                             ciphertext_buffer + ciphertext_len,
                             sign_size);
    cose_sign1_set_ciphertext(sign, sig_buffer, sig_len);
    sign_size = cose_sign1_sign(sign);
    coap_free_type(COAP_STRING, sig_buffer);
    if (sign_size == 0) {
      coap_log_warn("OSCORE: Signature Failure \n");
      coap_free_type(COAP_STRING, keystream);
      goto error;
    }
    /* signature at end of encrypted text  */
    ciphertext_len += sign_size;

    /* ENC_SIGNATURE = SIGNATURE XOR KEYSTREAM */
    if (!oscore_derive_keystream(osc_ctx,
                                 cose,
                                 coap_request,
                                 snd_ctx->sender_id,
                                 osc_ctx->id_context,
                                 sign_size,
                                 keystream,
                                 sign_size)) {
      coap_log_warn("OSCORE: Keystream Derivation Failure\n");
      coap_free_type(COAP_STRING, keystream);
      goto error;
    }
    for (size_t i = 0; i < sign_size; i++) {
      buffer[i] = buffer[i] ^ keystream[i];
    }
    coap_free_type(COAP_STRING, keystream);
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  /* Add in OSCORE option (previously computed) */
  if (!coap_insert_option(osc_pdu,
                          COAP_OPTION_OSCORE,
                          oscore_option_len,
                          oscore_option))
    goto error;

  /* Add now encrypted payload */
  if (!coap_add_data(osc_pdu, ciphertext_len, ciphertext_buffer))
    goto error;

  coap_free_type(COAP_OSCORE_BUF, ciphertext_buffer);
  ciphertext_buffer = NULL;

  coap_delete_pdu_lkd(plain_pdu);
  plain_pdu = NULL;

  if (association && (association->is_observe == 0 || (COAP_RESPONSE_CLASS(pdu->code) != 2 &&
                                                       pdu->code != COAP_RESPONSE_CODE(401))))
    oscore_delete_association(session, association);
  association = NULL;

  if (!coap_pdu_encode_header(osc_pdu, session->proto)) {
    goto error;
  }

  /*
   * Set up an association for handling a response if this is a request
   */
  if (coap_request) {
    association = oscore_find_association(session, &pdu_token);
    if (association) {
      /* Refresh the association */
      coap_delete_bin_const(association->nonce);
      association->nonce =
          coap_new_bin_const(cose->nonce.s, cose->nonce.length);
      if (association->nonce == NULL)
        goto error;
      coap_delete_bin_const(association->aad);
      association->aad = coap_new_bin_const(cose->aad.s, cose->aad.length);
      if (association->aad == NULL)
        goto error;
      if (doing_observe && observe_value == 1) {
        coap_delete_bin_const(association->obs_partial_iv);
        association->obs_partial_iv = association->partial_iv;
      } else {
        coap_delete_bin_const(association->partial_iv);
      }
      association->partial_iv =
          coap_new_bin_const(cose->partial_iv.s, cose->partial_iv.length);
      if (association->partial_iv == NULL)
        goto error;
      coap_oscore_association_set_recipient_ctx(association, rcp_ctx);
      coap_delete_pdu_lkd(association->sent_pdu);
      if (session->b_2_step != COAP_OSCORE_B_2_NONE || association->just_set_up) {
        size_t size;

        association->sent_pdu = coap_pdu_duplicate_lkd(pdu, session,
                                                       pdu_token.length,
                                                       pdu_token.s, NULL,
                                                       COAP_BOOL_FALSE);
        if (association->sent_pdu == NULL)
          goto error;
        if (coap_get_data(pdu, &size, &data)) {
          coap_add_data(association->sent_pdu, size, data);
        }
        association->just_set_up = 0;
      } else {
        association->sent_pdu = NULL;
      }
    } else if (!oscore_new_association(session,
                                       pdu,
                                       &pdu_token,
                                       rcp_ctx,
                                       &cose->aad,
                                       &cose->nonce,
                                       &cose->partial_iv,
                                       doing_observe)) {
      goto error;
    }
  }
  return osc_pdu;

error:
  if (association && (association->is_observe == 0 || (COAP_RESPONSE_CLASS(pdu->code) != 2 &&
                                                       pdu->code != COAP_RESPONSE_CODE(401))))
    oscore_delete_association(session, association);
  if (ciphertext_buffer)
    coap_free_type(COAP_OSCORE_BUF, ciphertext_buffer);
  coap_delete_pdu_lkd(osc_pdu);
  coap_delete_pdu_lkd(plain_pdu);
  return NULL;
}

static void
build_and_send_error_pdu(coap_session_t *session,
                         coap_pdu_t *rcvd,
                         coap_pdu_code_t code,
                         const char *diagnostic,
                         uint8_t *echo_data,
                         coap_bin_const_t *kid_context,
                         int encrypt_oscore) {
  coap_pdu_t *err_pdu = NULL;
  coap_bin_const_t token;
  int oscore_encryption = session->oscore_encryption;
  unsigned char buf[4];

  token = coap_pdu_get_token(rcvd);
  err_pdu = coap_pdu_init(rcvd->type == COAP_MESSAGE_NON ? COAP_MESSAGE_NON :
                          COAP_MESSAGE_ACK,
                          code,
                          rcvd->mid,
                          token.length + 2 + 8 +
                          (diagnostic ? strlen(diagnostic) : 0));
  if (!err_pdu)
    return;
  coap_add_token(err_pdu, token.length, token.s);
  if (echo_data) {
    coap_add_option_internal(err_pdu, COAP_OPTION_ECHO, 8, echo_data);
  } else if (kid_context == NULL) {
    coap_add_option_internal(err_pdu,
                             COAP_OPTION_MAXAGE,
                             coap_encode_var_safe(buf, sizeof(buf), 0),
                             buf);
  }
  if (diagnostic)
    coap_add_data(err_pdu, strlen(diagnostic), (const uint8_t *)diagnostic);
  session->oscore_encryption = encrypt_oscore;

  if ((echo_data || kid_context) && encrypt_oscore) {
    coap_pdu_t *osc_pdu;

    osc_pdu =
        coap_oscore_new_pdu_encrypted_lkd(session, err_pdu, kid_context,
                                          echo_data ? 1 : 0);
    if (!osc_pdu)
      goto fail_resp;
    session->oscore_encryption = 0;
    /* Pass the request so an Echo challenge, or the R2 of Appendix B.2, is
       cached in last_resp_pdu and a retransmission gets the same one back,
       not a new one. */
    coap_send_internal(session, osc_pdu, rcvd);
    coap_delete_pdu_lkd(err_pdu);
    err_pdu = NULL;
  } else {
    coap_send_internal(session, err_pdu, echo_data ? rcvd : NULL);
    err_pdu = NULL;
  }
fail_resp:
  session->oscore_encryption = oscore_encryption;
  coap_delete_pdu_lkd(err_pdu);
  return;
}

oscore_ctx_t *
coap_init_oscore_context_from_conf(coap_oscore_conf_t *oscore_conf) {
  oscore_ctx_t *oscore_ctx = oscore_derive_ctx_from_conf(oscore_conf);

  if (oscore_ctx == NULL) {
    goto error;
  }

  /* As all is stored in osc_ctx, oscore_conf is no longer needed */
  coap_free_type(COAP_STRING, oscore_conf);

  return oscore_ctx;
error:
  coap_delete_oscore_conf(oscore_conf);
  return NULL;
}

/*
 * Replay state of a Recipient Context before an incoming message advanced it.
 * Restored when the message then fails verification (RFC 8613 8.2 Step 6 /
 * 8.4 Step 5; Group OSCORE 7.2 / 7.4: "SHALL NOT update the Replay Window").
 * Unlike oscore_roll_back_seq(), a saved value of 0 is restored as well and
 * nothing is restored unless this message saved it.
 */
typedef struct {
  uint64_t last_seq;
  uint64_t sliding_window;
  uint8_t initial_state;
  uint8_t saved;
} oscore_replay_state_t;

static void
oscore_replay_save(oscore_replay_state_t *st, const oscore_recipient_ctx_t *rcp) {
  st->last_seq = rcp->last_seq;
  st->sliding_window = rcp->sliding_window;
  st->initial_state = rcp->initial_state;
  st->saved = 1;
}

static void
oscore_replay_restore(oscore_replay_state_t *st, oscore_recipient_ctx_t *rcp) {
  if (!st->saved)
    return;
  rcp->last_seq = st->last_seq;
  rcp->sliding_window = st->sliding_window;
  rcp->initial_state = st->initial_state;
  st->saved = 0;
  coap_log_oscore("OSCORE: replay state restored after verification failure\n");
}

/*
 * Appendix B.2: use another ID Context, and the keys derived from it, for a
 * message that still has to be verified. Returns the previous ID Context, to
 * put it back with oscore_update_ctx() if the verification fails.
 */
static coap_bin_const_t *
oscore_b_2_try_id_context(oscore_ctx_t *osc_ctx, coap_bin_const_t *id_context) {
  coap_bin_const_t *previous = osc_ctx->id_context;

  osc_ctx->id_context = NULL;
  oscore_update_ctx(osc_ctx, id_context);
  return previous;
}

/* pdu contains incoming message with encrypted COSE ciphertext payload
 * function returns decrypted message
 * and verifies signature, if present
 * returns NULL when decryption,verification fails
 */
coap_pdu_t *
coap_oscore_decrypt_pdu(coap_session_t *session,
                        coap_pdu_t *pdu) {
  return coap_oscore_decrypt_pdu_ext(session, pdu, 0);
}

/*
 * As coap_oscore_decrypt_pdu(), with flags.
 *
 * COAP_OSCORE_DECRYPT_NO_REPLAY (requests only): verify-only processing of
 * a request that is not received as a request, e.g. the phantom observation
 * request of draft-ietf-core-observe-multicast-notifications, Section 9.3.1:
 * - no replay check (RFC 8613 8.2 Step 3 skipped);
 * - the Recipient Context replay state (last_seq, sliding window, rollback
 *   values, initial_state) is neither read nor written;
 * - no Appendix B.1.2 / B.2 processing, no association (Token space), no
 *   change to the session, and nothing is sent (no error response, no ACK).
 * Replay protection of every other message is unchanged.
 */
coap_pdu_t *
coap_oscore_decrypt_pdu_ext(coap_session_t *session,
                            coap_pdu_t *pdu,
                            uint32_t flags) {
  coap_pdu_t *decrypt_pdu = NULL;
  coap_pdu_t *plain_pdu = NULL;
  const uint8_t *osc_value; /* value of OSCORE option */
  uint8_t osc_size;         /* size of OSCORE OPTION */
  coap_opt_iterator_t opt_iter;
  coap_opt_t *opt = NULL;
#if COAP_OSCORE_GROUP_SUPPORT
  uint8_t group_message = 0;
  cose_sign1_t sign[1];
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  cose_encrypt0_t cose[1];
  oscore_ctx_t *osc_ctx = NULL;
  uint8_t aad_buffer[AAD_BUF_LEN];
  uint8_t nonce_buffer[13];
  coap_bin_const_t aad;
  coap_bin_const_t nonce;
  int pltxt_size = 0;
  int got_resp_piv = 0;
  uint8_t resp_piv_data[sizeof(cose->partial_iv_data)];
  coap_bin_const_t resp_piv = { 0, resp_piv_data };
  int doing_resp_observe = 0;
  uint8_t coap_request = COAP_PDU_IS_REQUEST(pdu);
  int no_replay = (flags & COAP_OSCORE_DECRYPT_NO_REPLAY) != 0;
  oscore_replay_state_t replay_saved = { 0, 0, 0, 0 };
  coap_bin_const_t pdu_token;
  uint8_t *st_encrypt;
  size_t encrypt_len;
  size_t tag_len;
  oscore_recipient_ctx_t *rcp_ctx = NULL;
  oscore_association_t *association = NULL;
  oscore_association_t *decrypt_request_association = NULL;
  uint8_t external_aad_buffer[E_AAD_BUF_LEN];
  coap_bin_const_t external_aad;
  oscore_sender_ctx_t *snd_ctx = NULL;
  /* Appendix B.2 changes to undo if the message is not verified */
  COAP_OSCORE_B_2_STEP b_2_prev_step = session->b_2_step;
  coap_bin_const_t *b_2_prev_id_context = NULL;
  oscore_ctx_t *b_2_updated_ctx = NULL; /* Step 3 and step 4 */
  oscore_ctx_t *b_2_new_ctx = NULL;     /* Step 2 */
  int verified = 0;
#if COAP_CLIENT_SUPPORT
  coap_pdu_t *sent_pdu = NULL;
#endif /* COAP_CLIENT_SUPPORT */

  opt = coap_check_option(pdu, COAP_OPTION_OSCORE, &opt_iter);
  assert(opt);
  if (opt == NULL)
    return NULL;
  if (no_replay && !coap_request) {
    coap_log_warn("OSCORE: NO_REPLAY is only defined for requests\n");
    return NULL;
  }

  if (session->context->p_osc_ctx == NULL && session->context->oscore_find_cb == NULL) {
    coap_log_warn("OSCORE: Not enabled\n");
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_NOT_ENABLED,
                            session);
    return NULL;
  }

  if (pdu->data == NULL) {
    coap_log_warn("OSCORE: No protected payload\n");
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_NO_PROTECTED_PAYLOAD,
                            session);
    return NULL;
  }

  osc_size = coap_opt_length(opt);
  osc_value = coap_opt_value(opt);

  cose_encrypt0_init(cose); /* clear cose memory */
#if COAP_OSCORE_GROUP_SUPPORT
  cose_sign1_init(sign); /* clear sign memory */
#endif                   /* COAP_OSCORE_GROUP_SUPPORT */

  /* PDU code will be filled in after decryption */
  decrypt_pdu =
      coap_pdu_init(pdu->type, 0, pdu->mid, pdu->used_size);
  if (decrypt_pdu == NULL) {
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_INTERNAL_ERROR,
                            session);
    goto error;
  }

  /* Copy across the Token */
  pdu_token = coap_pdu_get_token(pdu);
  coap_add_token(decrypt_pdu, pdu_token.length, pdu_token.s);

  /*
   * 8.2/8.4 Step 1.
   * Copy outer options across, except E and OSCORE options
   */
  coap_option_iterator_init(pdu, &opt_iter, COAP_OPT_ALL);
  while ((opt = coap_option_next(&opt_iter))) {
    if (coap_option_filter_get(&session->context->oscore_e_options,
                               opt_iter.number) > 0) {
      /*
       * Registered by the application with
       * coap_register_option_is_oscore_e() as Class E, so the Outer
       * instance of it is discarded.
       */
      continue;
    }
    switch ((coap_code_opt_num_t)opt_iter.number) {
    /* 'E' options skipped */
    case COAP_OPTION_IF_MATCH:
    case COAP_OPTION_ETAG:
    case COAP_OPTION_IF_NONE_MATCH:
    case COAP_OPTION_OBSERVE:
    case COAP_OPTION_LOCATION_PATH:
    case COAP_OPTION_URI_PATH:
    case COAP_OPTION_URI_PATH_ABB:
    case COAP_OPTION_CONTENT_FORMAT:
    case COAP_OPTION_MAXAGE:
    case COAP_OPTION_URI_QUERY:
    case COAP_OPTION_ACCEPT:
    case COAP_OPTION_Q_BLOCK1:
    case COAP_OPTION_LOCATION_QUERY:
    case COAP_OPTION_BLOCK2:
    case COAP_OPTION_BLOCK1:
    case COAP_OPTION_SIZE2:
    case COAP_OPTION_Q_BLOCK2:
    case COAP_OPTION_SIZE1:
    case COAP_OPTION_NORESPONSE:
    case COAP_OPTION_ECHO:
    case COAP_OPTION_RTAG:
    /* OSCORE does not get copied across */
    case COAP_OPTION_OSCORE:
    /*
     * RFC8613 4.1 makes an option that is unknown, or for which OSCORE
     * processing is not defined, Class E, so an Outer instance of it is
     * dropped here like any other 'E' option.
     */
    default:
      break;
    /* 'U' options included */
    case COAP_OPTION_URI_HOST:
    case COAP_OPTION_URI_PORT:
    case COAP_OPTION_HOP_LIMIT:
    case COAP_OPTION_EDHOC:
    case COAP_OPTION_PROXY_URI:
    case COAP_OPTION_PROXY_SCHEME:
      if (!coap_add_option_internal(decrypt_pdu,
                                    opt_iter.number,
                                    coap_opt_length(opt),
                                    coap_opt_value(opt))) {
        if (!coap_request)
          coap_handle_event_lkd(session->context,
                                COAP_EVENT_OSCORE_INTERNAL_ERROR,
                                session);
        goto error;
      }
      break;
    }
  }

  if (coap_request) {
    uint64_t incoming_seq;
    /*
     * 8.2 Step 2
     * Decompress COSE object
     * Get Recipient Context based on kid and optional kid_context
     */
    if (oscore_decode_option_value(osc_value, osc_size, cose) == 0) {
      coap_log_warn("OSCORE: OSCORE Option cannot be decoded.\n");
      if (!no_replay)
        build_and_send_error_pdu(session,
                                 pdu,
                                 COAP_RESPONSE_CODE(402),
                                 "Failed to decode COSE",
                                 NULL,
                                 NULL,
                                 0);
      goto error_no_ack;
    }
    osc_ctx = oscore_find_context(session,
                                  cose->key_id,
                                  &cose->kid_context,
                                  NULL,
                                  &rcp_ctx);
    if (!osc_ctx) {
      if (cose->kid_context.length > 0 && !no_replay) {
        const uint8_t *ptr;
        size_t length;
        /* Appendix B.2 protocol check - Is the recipient key_id known */
        osc_ctx = oscore_find_context(session,
                                      cose->key_id,
                                      NULL,
                                      NULL,
                                      &rcp_ctx);
        ptr = cose->kid_context.s;
        length = cose->kid_context.length;
        if (ptr && osc_ctx && osc_ctx->rfc8613_b_2 &&
            rcp_ctx->mode == OSCORE_MODE_SINGLE) {
          /* Processing Appendix B.2 protocol */
          /* Need to CBOR unwrap kid_context */
          coap_bin_const_t kid_context;
          oscore_ctx_t *r2_ctx = NULL;
          oscore_recipient_ctx_t *r2_rcp_ctx = NULL;

          if (oscore_cbor_get_next_element(&ptr, &length) != CBOR_BYTE_STRING ||
              oscore_cbor_get_length_checked(&ptr, &length,
                                             &kid_context.length) != 0 ||
              kid_context.length != length)
            goto error;
          /* This has to fit into an OSCORE option max 255.
           * Initial byte, kid_context size, partial IV size and kid size have to be there
           */
          if (kid_context.length >= 255 - 1 - 1 - cose->partial_iv.length - cose->key_id.length)
            goto error;
          kid_context.s = ptr;
          cose_encrypt0_set_kid_context(cose, (coap_bin_const_t *)&kid_context);

          if (session->oscore_r2 != 0 &&
              cose->kid_context.length > sizeof(session->oscore_r2) &&
              memcmp(cose->kid_context.s, &session->oscore_r2,
                     sizeof(session->oscore_r2)) == 0) {
            /* The ID Context starts with the R2 that was sent in step 2 */
            r2_ctx = oscore_find_context_in_ram(session->context,
                                                cose->key_id,
                                                NULL,
                                                (uint8_t *)&session->oscore_r2,
                                                &r2_rcp_ctx);
          }
          if (r2_ctx) {
            /* B.2 step 4 */
            coap_bin_const_t *kc = coap_new_bin_const(cose->kid_context.s,
                                                      cose->kid_context.length);

            if (kc == NULL)
              goto error;

            session->b_2_step = COAP_OSCORE_B_2_STEP_4;
            coap_log_oscore("Appendix B.2 server step 4 (R2 || R3)\n");
            osc_ctx = r2_ctx;
            rcp_ctx = r2_rcp_ctx;
            b_2_prev_id_context = oscore_b_2_try_id_context(osc_ctx, kc);
            b_2_updated_ctx = osc_ctx;
          } else if (osc_ctx->id_context &&
                     coap_binary_equal(osc_ctx->id_context,
                                       &cose->kid_context)) {
            /* Request #2 again, for which step 4 has been done */
            session->b_2_step = COAP_OSCORE_B_2_NONE;
          } else {
            session->b_2_step = COAP_OSCORE_B_2_STEP_2;
            coap_log_oscore("Appendix B.2 server step 2 (ID1)\n");
            osc_ctx = oscore_duplicate_ctx(session->context,
                                           osc_ctx,
                                           osc_ctx->sender_context->sender_id,
                                           &cose->key_id,
                                           &cose->kid_context);
            if (osc_ctx == NULL)
              goto error;
            osc_ctx->b_2_derived = 1;
            b_2_new_ctx = osc_ctx;
            /*
             * Complete the Verify (B.2 step 2)
             * before sending back the response
             */
            rcp_ctx = osc_ctx->recipient_chain;
          }
        } else {
          osc_ctx = NULL;
        }
      }
    } else if (!no_replay && session->b_2_step != COAP_OSCORE_B_2_NONE) {
      session->b_2_step = COAP_OSCORE_B_2_NONE;
      coap_log_oscore("Appendix B.2 server finished\n");
    }
    if (!osc_ctx) {
      coap_log_err("OSCORE: Security Context not found\n");
      oscore_log_hex_value(COAP_LOG_OSCORE, "key_id", &cose->key_id);
      oscore_log_hex_value(COAP_LOG_OSCORE, "kid_context", &cose->kid_context);
      if (!no_replay)
        build_and_send_error_pdu(session,
                                 pdu,
                                 COAP_RESPONSE_CODE(401),
                                 "Security context not found",
                                 NULL,
                                 NULL,
                                 0);
      goto error_no_ack;
    }
    /*
     * to be used for encryption of returned response later, but with
     * Appendix B.2 only once the request has been verified
     */
    if (!no_replay && !b_2_new_ctx && !b_2_updated_ctx)
      coap_oscore_session_set_recipient_ctx(session, rcp_ctx);
    snd_ctx = osc_ctx->sender_context;

    /*
     * 8.2 Step 3.
     * Verify Partial IV is not duplicated.
     *
     * Requires in COSE object as appropriate
     *   partial_iv (as received)
     *
     * Skipped with COAP_OSCORE_DECRYPT_NO_REPLAY, together with the
     * last_seq update below.
     */
    if (!no_replay)
      oscore_replay_save(&replay_saved, rcp_ctx);
    if (no_replay) {
      coap_log_oscore("OSCORE: no replay check, replay state unchanged\n");
    } else if ((rcp_ctx->initial_state == 0 || osc_ctx->rfc8613_b_1_2 == 0) &&
               !oscore_validate_sender_seq(rcp_ctx, cose)) {
      coap_log_warn("OSCORE: Replayed or old message\n");
      build_and_send_error_pdu(session,
                               pdu,
                               COAP_RESPONSE_CODE(401),
                               "Replay detected",
                               NULL,
                               NULL,
                               0);
      goto error_no_ack;
    }
    if (!no_replay && rcp_ctx->initial_state == 1) {
      incoming_seq =
          coap_decode_var_bytes8(cose->partial_iv.s, cose->partial_iv.length);
      rcp_ctx->last_seq = incoming_seq;
    }
  } else { /* !coap_request */
    /*
     * 8.4 Step 2
     * Decompress COSE object
     * Get Recipient Context based on token
     */
    if (oscore_decode_option_value(osc_value, osc_size, cose) == 0) {
      coap_log_warn("OSCORE: OSCORE Option cannot be decoded.\n");
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_DECODE_ERROR,
                            session);
      goto error;
    }
    got_resp_piv = cose->partial_iv.length ? 1 : 0;

    association = oscore_find_association(session, &pdu_token);
    if (association) {
      rcp_ctx = association->recipient_ctx;
      osc_ctx = rcp_ctx->osc_ctx;
      snd_ctx = osc_ctx->sender_context;
#if COAP_CLIENT_SUPPORT
      sent_pdu = association->sent_pdu;
      if (session->b_2_step != COAP_OSCORE_B_2_NONE) {
        const uint8_t *ptr = cose->kid_context.s;
        size_t length = cose->kid_context.length;

        if (ptr) {
          /* Need to CBOR unwrap kid_context */
          coap_bin_const_t kid_context;

          if (oscore_cbor_get_next_element(&ptr, &length) != CBOR_BYTE_STRING ||
              oscore_cbor_get_length_checked(&ptr, &length,
                                             &kid_context.length) != 0 ||
              kid_context.length != length)
            goto error;
          /* This has to fit into an OSCORE option max 255.
           * Initial byte, kid_context size, partial IV size and kid size have to be there
           */
          if (kid_context.length >= 255 - 1 - 1 - cose->partial_iv.length - cose->key_id.length)
            goto error;
          kid_context.s = ptr;
          cose_encrypt0_set_kid_context(cose, &kid_context);
        }
        if (ptr && osc_ctx->id_context &&
            !coap_binary_equal(osc_ctx->id_context, &cose->kid_context)) {
          /* If Appendix B.2 step 3 is in operation */
          /* Need to update Security Context with new (R2 || ID1) ID Context */
          coap_binary_t *kc = coap_new_binary(cose->kid_context.length +
                                              osc_ctx->id_context->length);

          if (kc == NULL) {
            coap_handle_event_lkd(session->context,
                                  COAP_EVENT_OSCORE_INTERNAL_ERROR,
                                  session);
            goto error;
          }

          memcpy(kc->s, cose->kid_context.s, cose->kid_context.length);
          memcpy(&kc->s[cose->kid_context.length],
                 osc_ctx->id_context->s,
                 osc_ctx->id_context->length);

          session->b_2_step = COAP_OSCORE_B_2_STEP_3;
          coap_log_oscore("Appendix B.2 client step 3 (R2 || ID1)\n");
          b_2_prev_id_context = oscore_b_2_try_id_context(osc_ctx,
                                                          (coap_bin_const_t *)kc);
          b_2_updated_ctx = osc_ctx;
        } else {
          session->b_2_step = COAP_OSCORE_B_2_STEP_5;
          coap_log_oscore("Appendix B.2 client step 5 (R2 || R3)\n");
        }
      }
#endif /* COAP_CLIENT_SUPPORT */
    } else {
      coap_log_crit("OSCORE: Security Context association not found\n");
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_NO_SECURITY,
                            session);
      goto error;
    }
  }

#if COAP_OSCORE_GROUP_SUPPORT
  group_message = rcp_ctx->mode == OSCORE_MODE_GROUP;
  if ((cose->group_flag == 1 && rcp_ctx->mode != OSCORE_MODE_GROUP) ||
      (cose->group_flag == 0 && rcp_ctx->mode == OSCORE_MODE_GROUP)) {
    /* mode cannot be treated according to oscore context */
    coap_log_warn("OSCORE: Unsupported mode\n");
    coap_handle_event_lkd(session->context, COAP_EVENT_OSCORE_NO_SECURITY, session);
    goto error;
  }

  if (rcp_ctx->mode == OSCORE_MODE_GROUP && coap_request)
    cose_encrypt0_set_alg(cose, osc_ctx->alg_group_enc);
  else
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    cose_encrypt0_set_alg(cose, osc_ctx->aead_alg);

  if (coap_request) {
    /*
     * RFC8613 8.2 Step 4.
     * Compose the External AAD and then AAD
     *
     * OSCORE_option requires
     *  partial_iv                    (cose partial_iv)
     *  kid_context                   (cose kid_context)
     *  key_id                        (cose key_id)
     *  group_flag
     *
     * Non Group requires the following
     *   RFC8613 5.4
     *   oscore_version               1
     *   algorithms [
     *     aead_alg                   (osc_ctx)
     *   ]
     *   request_kid                  (request key_id using cose)
     *   request_piv                  (request partial_iv using cose)
     *   options                      (none at present)
     * Group requires the following
     *   RFCxxxx 3.4
     *   oscore_version               1
     *   algorithms [
     *     aead_alg                   (osc_ctx) (pairwise mode)
     *     alg_group_enc              (osc_ctx) (group mode)
     *     alg_signature              (osc_ctx) (group mode)
     *     alg_pairwise_key_agreement (osc_ctx) (pairwise mode)
     *   ]
     *   request_kid                  (request key_id using cose)
     *   request_piv                  (request partial_iv using cose)
     *   options                      (none at present)
     *   request_kid_context          (osc_ctx id_context)
     *   OSCORE_option                (parameter)
     *   sender_cred                  (osc_ctx sender_context credentials)
     *   gm_cred                      (osc_ctx gm_cred)
     *
     * Note: No I options at present
     */

    /* External AAD */
    external_aad.s = external_aad_buffer;
    external_aad.length = oscore_prepare_e_aad(osc_ctx,
                                               cose,
                                               osc_value,
                                               osc_size,
#if COAP_OSCORE_GROUP_SUPPORT
                                               rcp_ctx->rem_cred,
                                               rcp_ctx->mode,
#else  /* COAP_OSCORE_GROUP_SUPPORT */
                                               NULL,
#endif /* COAP_OSCORE_GROUP_SUPPORT */
                                               external_aad_buffer,
                                               sizeof(external_aad_buffer));
    if (external_aad.length == 0)
      goto error;
    cose_encrypt0_set_external_aad(cose, &external_aad);

    /* AAD */
    aad.s = aad_buffer;
    aad.length = oscore_prepare_aad(external_aad_buffer,
                                    external_aad.length,
                                    aad_buffer,
                                    sizeof(aad_buffer));
    if (aad.length == 0)
      goto error;
    assert(aad.length < AAD_BUF_LEN);
    cose_encrypt0_set_aad(cose, &aad);

    /*
     * RFC8613 8.2 Step 5.
     * Compute the AEAD nonce.
     *
     * Requires in COSE object as appropriate
     *   key_id (kid) (Recipient ID)
     *   partial_iv   (as received in request)
     *   common_iv    (already in osc_ctx)
     */
    nonce.s = nonce_buffer;
    nonce.length = 13;
    oscore_generate_nonce(cose, osc_ctx, nonce_buffer, 13);
    cose_encrypt0_set_nonce(cose, &nonce);
    /*
     * Set up an association for use in the response
     * (none with COAP_OSCORE_DECRYPT_NO_REPLAY: no response follows)
     */
    association = no_replay ? NULL :
                  oscore_find_association(session, &pdu_token);
    if (association) {
      /* Refresh the association */
      coap_delete_bin_const(association->nonce);
      association->nonce =
          coap_new_bin_const(cose->nonce.s, cose->nonce.length);
      if (association->nonce == NULL)
        goto error;
      coap_delete_bin_const(association->partial_iv);
      association->partial_iv =
          coap_new_bin_const(cose->partial_iv.s, cose->partial_iv.length);
      if (association->partial_iv == NULL)
        goto error;
      coap_delete_bin_const(association->aad);
      association->aad = coap_new_bin_const(cose->aad.s, cose->aad.length);
      if (association->aad == NULL)
        goto error;
      coap_oscore_association_set_recipient_ctx(association, rcp_ctx);
      /* So association is not released when handling decrypt */
      association = NULL;
    } else {
      if (!no_replay && !oscore_new_association(session,
                                                NULL,
                                                &pdu_token,
                                                rcp_ctx,
                                                &cose->aad,
                                                &cose->nonce,
                                                &cose->partial_iv,
                                                0)) {
        goto error;
      }
      /*
       * New association for this request; delete on failure below if no
       * OSCORE-protected response will be sent. Refreshed associations are
       * left on the session (association cleared above).
       */
      decrypt_request_association = no_replay ? NULL :
                                    oscore_find_association(session, &pdu_token);
    }
    /* So association is not released when handling decrypt */
    association = NULL;
  } else { /* ! coap_request */
    /* Need to do nonce before AAD because of different partial_iv */
    /*
     * 8.4 Step 4.
     * Compose the AEAD nonce.
     */
    cose_encrypt0_set_key_id(cose, rcp_ctx->recipient_id);
    if (cose->partial_iv.length == 0) {
      cose_encrypt0_set_partial_iv(cose, association->partial_iv);
      cose_encrypt0_set_nonce(cose, association->nonce);
    } else {
      uint64_t last_seq;

      oscore_replay_save(&replay_saved, rcp_ctx);
      if ((rcp_ctx->initial_state == 0 || osc_ctx->rfc8613_b_1_2 == 0) &&
          !oscore_validate_sender_seq(rcp_ctx, cose)) {
        coap_log_warn("OSCORE: Replayed or old message\n");
        goto error;
      }
      last_seq =
          coap_decode_var_bytes8(cose->partial_iv.s, cose->partial_iv.length);
      if (rcp_ctx->last_seq>= OSCORE_SEQ_MAX) {
        coap_log_warn("OSCORE Replay protection, SEQ larger than SEQ_MAX.\n");
        goto error;
      }
      if (last_seq > rcp_ctx->last_seq)
        rcp_ctx->last_seq = last_seq;
      /*
       * Requires in COSE object as appropriate
       *   kid (set above)
       *   partial_iv (as received)
       *   common_iv (already in osc_ctx)
       */
      oscore_generate_nonce(cose, osc_ctx, nonce_buffer, 13);
      nonce.s = nonce_buffer;
      nonce.length = 13;
      cose_encrypt0_set_nonce(cose, &nonce);
    }
#ifdef OSCORE_EXTRA_DEBUG
    dump_cose(cose, "!req post set nonce");
#endif /* OSCORE_EXTRA_DEBUG */
    /*
     * 8.4 Step 3.
     * Compose the External AAD and then AAD
     *
     * OSCORE_option requires
     *  partial_iv                    (cose partial_iv)
     *  kid_context                   (cose kid_context)
     *  key_id                        (cose key_id)
     *  group_flag
     *
     * Non Group requires the following
     *   RFC8613 5.4
     *   oscore_version               1
     *   algorithms [
     *     aead_alg                   (osc_ctx)
     *   ]
     *   request_kid                  (request key_id using cose)
     *   request_piv                  (request partial_iv using cose)
     *   options                      (none at present)
     * Group requires the following
     *   RFCxxxx 3.4
     *   oscore_version               1
     *   algorithms [
     *     aead_alg                   (osc_ctx) (pairwise mode)
     *     alg_group_enc              (osc_ctx) (group mode)
     *     alg_signature              (osc_ctx) (group mode)
     *     alg_pairwise_key_agreement (osc_ctx) (pairwise mode)
     *   ]
     *   request_kid                  (request key_id using cose)
     *   request_piv                  (request partial_iv using cose)
     *   options                      (none at present)
     *   request_kid_context          (osc_ctx id_context)
     *   OSCORE_option                (parameter)
     *   sender_cred                  (osc_ctx sender_context credentials)
     *   gm_cred                      (osc_ctx gm_cred)
     *
     * Note: No I options at present
     */

    /* External AAD */
    cose_encrypt0_set_key_id(cose, snd_ctx->sender_id);
    if (got_resp_piv) {
      /* Keep the response Partial IV for the Observe option */
      resp_piv.length = cose->partial_iv.length;
      memcpy(resp_piv_data, cose->partial_iv.s, resp_piv.length);
    }
    if (association->is_observe && association->obs_partial_iv && got_resp_piv) {
      cose_encrypt0_set_partial_iv(cose, association->obs_partial_iv);
    } else {
      cose_encrypt0_set_partial_iv(cose, association->partial_iv);
    }
#ifdef OSCORE_EXTRA_DEBUG
    dump_cose(cose, "!req pre aad");
#endif /* OSCORE_EXTRA_DEBUG */
    external_aad.s = external_aad_buffer;
    external_aad.length = oscore_prepare_e_aad(osc_ctx,
                                               cose,
#if COAP_OSCORE_GROUP_SUPPORT
                                               osc_value,
                                               osc_size,
                                               rcp_ctx->rem_cred,
                                               rcp_ctx->mode,
#else  /* COAP_OSCORE_GROUP_SUPPORT */
                                               NULL,
                                               0,
                                               NULL,
#endif /* COAP_OSCORE_GROUP_SUPPORT */
                                               external_aad_buffer,
                                               sizeof(external_aad_buffer));
    if (external_aad.length == 0)
      goto error;
    cose_encrypt0_set_external_aad(cose, &external_aad);

    /* AAD */
    aad.s = aad_buffer;
    aad.length = oscore_prepare_aad(external_aad_buffer,
                                    external_aad.length,
                                    aad_buffer,
                                    sizeof(aad_buffer));
    if (aad.length == 0)
      goto error;
    assert(aad.length < AAD_BUF_LEN);
    cose_encrypt0_set_aad(cose, &aad);
#ifdef OSCORE_EXTRA_DEBUG
    dump_cose(cose, "!req post set aad");
#endif /* OSCORE_EXTRA_DEBUG */
  }

  /*
   * 8.2 Step 6 / 8.4 Step 5.
   * Decrypt the COSE object.
   *
   * Requires in COSE object as appropriate
   *   alg   (already set)
   *   key
   *   nonce (already set)
   *   aad   (already set)
   *   ciphertext
   */
  st_encrypt = pdu->data;
  encrypt_len = pdu->used_size - (pdu->data - pdu->token);
#if COAP_OSCORE_GROUP_SUPPORT
  if (group_message == 1)
    encrypt_len = encrypt_len - 64 /* snd_ctx->sender_cred->sign_size */;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  if (encrypt_len <= 0) {
    coap_log_warn("OSCORE: No protected payload\n");
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_NO_PROTECTED_PAYLOAD,
                            session);
    goto error;
  }
  cose_encrypt0_set_key(cose, rcp_ctx->recipient_key);
  cose_encrypt0_set_ciphertext(cose, st_encrypt, encrypt_len);

  tag_len = cose_tag_len(cose->alg);
  if (encrypt_len <= tag_len) {
    /* Too short to hold the AEAD tag plus a 1 byte inner code; a shorter
       value would underflow encrypt_len - tag_len below */
    coap_log_warn("OSCORE: Ciphertext too short\n");
    if (coap_request) {
      build_and_send_error_pdu(session,
                               pdu,
                               COAP_RESPONSE_CODE(400),
                               "Decryption failed",
                               NULL,
                               NULL,
                               0);
      oscore_roll_back_seq(rcp_ctx);
      goto error_no_ack;
    }
    coap_handle_event_lkd(session->context,
                          COAP_EVENT_OSCORE_DECRYPTION_FAILURE,
                          session);
    goto error;
  }
  /* Decrypt into plain_pdu, so code (token), options and data are in place */
  plain_pdu = coap_pdu_init(pdu->type, 0, 0, encrypt_len /* - tag_len */);
  if (plain_pdu == NULL) {
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_INTERNAL_ERROR,
                            session);
    goto error;
  }

  /* need the tag_len on the end for TinyDTLS to do its work - yuk */
  if (!coap_pdu_resize(plain_pdu, encrypt_len /* - tag_len */)) {
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_INTERNAL_ERROR,
                            session);
    goto error;
  }

  /* Account for 1 byte 'code' used as token */
  plain_pdu->e_token_length = 1;
  plain_pdu->actual_token.length = 1;
  /* Account for the decrypted data */
  plain_pdu->used_size = encrypt_len - tag_len;

#if COAP_OSCORE_GROUP_SUPPORT
  if (group_message == 1) {
    /* verify signature */
    size_t sign_size = 64 /* snd_ctx->sender_cred->sign_size */;
    uint8_t *st_signature = st_encrypt + encrypt_len;
    uint8_t *sig_buffer = NULL;
    size_t sig_len = external_aad.length + encrypt_len + 30;
    int sign_res;
    uint8_t *keystream = coap_malloc_type(COAP_STRING, sign_size);

    if (keystream == NULL) {
      oscore_replay_restore(&replay_saved, rcp_ctx);
      goto error;
    }
    sig_buffer = coap_malloc_type(COAP_STRING, sig_len);
    if (sig_buffer == NULL) {
      coap_free_type(COAP_STRING, keystream);
      oscore_replay_restore(&replay_saved, rcp_ctx);
      goto error;
    }
    oscore_populate_sign(sign, osc_ctx, rcp_ctx->rem_cred, NULL);
    sig_len = oscore_prepare_sig_structure(sig_buffer,
                                           sig_len,
                                           external_aad_buffer,
                                           external_aad.length,
                                           st_encrypt,
                                           encrypt_len);
    if (sig_len == 0) {
      coap_log_warn("OSCORE: Signature Structure Failure\n");
      coap_free_type(COAP_STRING, sig_buffer);
      coap_free_type(COAP_STRING, keystream);
      oscore_replay_restore(&replay_saved, rcp_ctx);
      goto error;
    }
    cose_sign1_set_signature(sign, st_signature, sign_size);
    cose_sign1_set_ciphertext(sign, sig_buffer, sig_len);

    /* SIGNATURE = ENC_SIGNATURE XOR KEYSTREAM */
    if (!oscore_derive_keystream(osc_ctx,
                                 cose,
                                 coap_request,
                                 rcp_ctx->recipient_id,
                                 osc_ctx->id_context,
                                 sign_size,
                                 keystream,
                                 sign_size)) {
      coap_log_warn("OSCORE: Keystream Derivation Failure\n");
      coap_free_type(COAP_STRING, sig_buffer);
      coap_free_type(COAP_STRING, keystream);
      oscore_replay_restore(&replay_saved, rcp_ctx);
      goto error;
    }
    for (size_t i = 0; i < sign_size; i++) {
      st_signature[i] = st_signature[i] ^ keystream[i];
    }
    coap_free_type(COAP_STRING, keystream);

    sign_res = cose_sign1_verify(sign);
    coap_free_type(COAP_STRING, sig_buffer);
    if (sign_res == 0) {
      coap_log_warn("OSCORE: Signature verification Failure\n");
      oscore_replay_restore(&replay_saved, rcp_ctx);
      if (coap_request) {
        if (!no_replay)
          build_and_send_error_pdu(session,
                                   pdu,
                                   COAP_RESPONSE_CODE(400),
                                   "Decryption failed",
                                   NULL,
                                   NULL,
                                   0);
        goto error_no_ack;
      } else {
        coap_handle_event_lkd(session->context,
                              COAP_EVENT_OSCORE_SIGNATURE_FAILURE,
                              session);
        goto error;
      }
    }
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  dump_cose(cose, "Pre decrypt");
  pltxt_size =
      cose_encrypt0_decrypt(cose, plain_pdu->token, encrypt_len - tag_len);
  if (pltxt_size <= 0) {
    coap_log_warn("OSCORE: Decryption Failure, result code: %d \n",
                  (int)pltxt_size);
    oscore_replay_restore(&replay_saved, rcp_ctx);
    if (coap_request) {
      if (no_replay)
        goto error_no_ack; /* nothing was advanced, nothing to roll back */
      build_and_send_error_pdu(session,
                               pdu,
                               COAP_RESPONSE_CODE(400),
                               "Decryption failed",
                               NULL,
                               NULL,
                               0);
      oscore_roll_back_seq(rcp_ctx);
      goto error_no_ack;
    } else {
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_DECRYPTION_FAILURE,
                            session);
      oscore_roll_back_seq(rcp_ctx);
    }
    goto error;
  }
  /* Replay window update is now verified */
  rcp_ctx->rollback_valid = 0;
  /* As is the Appendix B.2 ID Context */
  verified = 1;
  if (b_2_updated_ctx) {
    if (coap_request) {
      /* Step 4 is where the previous Security Context with this client gets
         replaced. The session may also have one with another client, which
         then stays (e.g. they use the same proxy). */
      if (session->recipient_ctx && session->recipient_ctx != rcp_ctx &&
          session->recipient_ctx->osc_ctx->b_2_derived &&
          coap_binary_equal(session->recipient_ctx->recipient_id,
                            rcp_ctx->recipient_id))
        oscore_remove_context(session->context, session->recipient_ctx->osc_ctx);
      coap_oscore_session_set_recipient_ctx(session, rcp_ctx);
      session->oscore_r2 = 0;
    }
    coap_delete_bin_const(b_2_prev_id_context);
    b_2_prev_id_context = NULL;
    b_2_updated_ctx = NULL;
  }
  if (coap_request && rcp_ctx->initial_state == 0 &&
      session->context->oscore_update_seq_num_cb != NULL) {
    /* notify custom credential storage */
    coap_lock_callback(session->context->oscore_update_seq_num_cb(session,
                       rcp_ctx->recipient_id,
                       osc_ctx->id_context,
                       rcp_ctx->last_seq,
                       rcp_ctx->sliding_window));
  }

  assert((size_t)pltxt_size < pdu->alloc_size + pdu->max_hdr_size);

  /* Appendix B.2 Trap */
  if (!no_replay && session->b_2_step == COAP_OSCORE_B_2_STEP_2) {
    /* Need to update Security Context with new (R2 || ID1) ID Context */
    coap_binary_t *kc =
        coap_new_binary(sizeof(session->oscore_r2) + cose->kid_context.length);
    coap_bin_const_t oscore_r2;
    uint64_t r2;

    if (kc == NULL) {
      if (!coap_request)
        coap_handle_event_lkd(session->context,
                              COAP_EVENT_OSCORE_INTERNAL_ERROR,
                              session);
      goto error;
    }

    if (!coap_prng_lkd(&r2, sizeof(r2))) {
      coap_log_warn("OSCORE: No random data for R2\n");
      /* R2 is not set, so that the next request is handled as step 2 */
      coap_delete_binary(kc);
      goto error;
    }
    if (session->oscore_r2 != 0) {
      /* Only the last R2 is kept, so the Security Context of the one before
         is not going to be used, whichever client it was for */
      oscore_ctx_t *old_ctx = session->context->p_osc_ctx;

      while (old_ctx &&
             (old_ctx == osc_ctx || !old_ctx->b_2_derived ||
              !old_ctx->id_context ||
              old_ctx->id_context->length < sizeof(session->oscore_r2) ||
              memcmp(old_ctx->id_context->s, &session->oscore_r2,
                     sizeof(session->oscore_r2)) != 0)) {
        old_ctx = old_ctx->next != session->context->p_osc_ctx ?
                  old_ctx->next : NULL;
      }
      if (old_ctx) {
        if (session->recipient_ctx == old_ctx->recipient_chain)
          coap_oscore_session_set_recipient_ctx(session, rcp_ctx);
        oscore_remove_context(session->context, old_ctx);
      }
    }
    /* An existing Security Context is used until step 4 has been verified */
    if (session->recipient_ctx == NULL)
      coap_oscore_session_set_recipient_ctx(session, rcp_ctx);
    b_2_new_ctx = NULL;
    session->oscore_r2 = r2;
    memcpy(kc->s, &session->oscore_r2, sizeof(session->oscore_r2));
    memcpy(&kc->s[sizeof(session->oscore_r2)],
           cose->kid_context.s,
           cose->kid_context.length);

    coap_log_oscore("Appendix B.2 server step 2 (R2 || ID1)\n");
    oscore_update_ctx(osc_ctx, (coap_bin_const_t *)kc);

    oscore_r2.length = sizeof(session->oscore_r2);
    oscore_r2.s = (const uint8_t *)&session->oscore_r2;
    coap_log_oscore("Appendix B.2 server step 2 plain response\n");
    build_and_send_error_pdu(session,
                             pdu,
                             COAP_RESPONSE_CODE(401),
                             NULL,
                             NULL,
                             &oscore_r2,
                             1);
    decrypt_request_association = NULL;
    goto error_no_ack;
  }
#if COAP_CLIENT_SUPPORT
  if (!no_replay && session->b_2_step == COAP_OSCORE_B_2_STEP_3) {
    coap_log_oscore("Appendix B.2 client step 3 (R2 || R3)\n");
    coap_pdu_encode_header(plain_pdu, session->proto);
    plain_pdu->actual_token.s = plain_pdu->token;
    plain_pdu->code = plain_pdu->token[0];
    if (plain_pdu->code != COAP_RESPONSE_CODE(401)) {
      coap_log_warn("OSCORE Appendix B.2: Expected 4.01 response\n");
    }
    /* Skip the options */
    coap_option_iterator_init(plain_pdu, &opt_iter, COAP_OPT_ALL);
    while (coap_option_next(&opt_iter)) {
    }
    if (opt_iter.length > 0 && opt_iter.next_option &&
        opt_iter.next_option[0] == COAP_PAYLOAD_START) {
      plain_pdu->data = &opt_iter.next_option[1];
    }
    coap_log_oscore("Inner Response PDU (plaintext)\n");
    coap_show_pdu(COAP_LOG_OSCORE, plain_pdu);
    /*
     * Need to update Security Context with new (R2 || R3) ID Context
     * and retransmit the request
     */
    coap_binary_t *kc = coap_new_binary(cose->kid_context.length + 8);

    if (kc == NULL) {
      if (!coap_request)
        coap_handle_event_lkd(session->context,
                              COAP_EVENT_OSCORE_INTERNAL_ERROR,
                              session);
      goto error;
    }
    memcpy(kc->s, cose->kid_context.s, cose->kid_context.length);
    if (!coap_prng_lkd(&kc->s[cose->kid_context.length], 8)) {
      coap_log_warn("OSCORE: No random data for R3\n");
      /* ID Context stays as R2 || ID1, which the next request then uses */
      coap_delete_binary(kc);
      if (!coap_request)
        coap_handle_event_lkd(session->context,
                              COAP_EVENT_OSCORE_INTERNAL_ERROR,
                              session);
      goto error;
    }

    oscore_update_ctx(osc_ctx, (coap_bin_const_t *)kc);

    coap_cancel_all_messages(session->context,
                             session,
                             &pdu->actual_token);
    coap_send_ack_lkd(session, pdu);
    if (sent_pdu) {
      coap_log_oscore("Appendix B.2 retransmit pdu\n");
      if (!session->b_2_retransmit_token) {
        session->b_2_retransmit_token = coap_new_str_const(sent_pdu->actual_token.s,
                                                           sent_pdu->actual_token.length);
      }
      if (coap_retransmit_oscore_pdu(session, sent_pdu, NULL) ==
          COAP_INVALID_MID)
        goto error_no_ack;
    }
    goto error_no_ack;
  }
#endif /* COAP_CLIENT_SUPPORT */

#if COAP_SERVER_SUPPORT
  /* Appendix B.1.2 request Trap */
  if (coap_request && !no_replay && osc_ctx->rfc8613_b_1_2) {
    if (rcp_ctx->initial_state == 1) {
      opt = coap_check_option(plain_pdu, COAP_OPTION_ECHO, &opt_iter);
      if (opt) {
        /* Verify Client is genuine */
        if (coap_opt_length(opt) == 8 &&
            memcmp(coap_opt_value(opt), rcp_ctx->echo_value, 8) == 0) {
          /* This clears rcp_ctx->initial_state */
          if (!oscore_validate_sender_seq(rcp_ctx, cose)) {
            coap_log_warn("OSCORE: Replayed or old message\n");
            build_and_send_error_pdu(session,
                                     pdu,
                                     COAP_RESPONSE_CODE(401),
                                     "Replay detected",
                                     NULL,
                                     NULL,
                                     0);
            goto error_no_ack;
          } else {
            if (session->context->oscore_update_seq_num_cb != NULL) {
              /* notify echo challenge changed */
              coap_lock_callback(session->context->oscore_update_seq_num_cb(session,
                                 rcp_ctx->recipient_id,
                                 osc_ctx->id_context,
                                 rcp_ctx->last_seq,
                                 rcp_ctx->sliding_window));
            }
          }
        } else
          goto error;
      } else {
        /* RFC 8163 Appendix B.1.2 */
        if (session->b_2_step == COAP_OSCORE_B_2_STEP_4) {
          session->b_2_step = COAP_OSCORE_B_2_NONE;
          coap_log_oscore("Appendix B.2 server finished\n");
        }
        if (!coap_prng_lkd(rcp_ctx->echo_value,
                           sizeof(rcp_ctx->echo_value))) {
          coap_log_warn("OSCORE: No random data for Echo\n");
          goto error;
        }
        coap_log_oscore("Appendix B.1.2 server plain response\n");

        build_and_send_error_pdu(session,
                                 pdu,
                                 COAP_RESPONSE_CODE(401),
                                 NULL,
                                 rcp_ctx->echo_value,
                                 NULL,
                                 1);
        decrypt_request_association = NULL;
        goto error_no_ack;
      }
    }
  }
#endif /* COAP_SERVER_SUPPORT */

  /*
   * 8.2 Step 7 / 8.4 Step 6.
   * Add decrypted Code, options and payload
   * [OSCORE option not copied across previously]
   */

  /* PDU code is pseudo plain_pdu token */
  decrypt_pdu->code = plain_pdu->token[0];

  /* Copy inner decrypted options across */
  coap_option_iterator_init(plain_pdu, &opt_iter, COAP_OPT_ALL);
  while ((opt = coap_option_next(&opt_iter))) {
    size_t len;
    size_t bias;

    switch (opt_iter.number) {
    case COAP_OPTION_OSCORE:
      break;
    case COAP_OPTION_OBSERVE:
      if (!coap_request) {
        const coap_bin_const_t *piv = got_resp_piv ? &resp_piv :
                                      &cose->partial_iv;

        bias = piv->length > 3 ? piv->length - 3 : 0;
        len = piv->length > 3 ? 3 : piv->length;
        /* Make Observe option reflect last 3 bytes of partial_iv */
        if (!coap_add_option_internal(
                decrypt_pdu,
                opt_iter.number,
                len,
                piv->s ? &piv->s[bias] : NULL)) {
          coap_handle_event_lkd(session->context,
                                COAP_EVENT_OSCORE_INTERNAL_ERROR,
                                session);
          goto error;
        }
        doing_resp_observe = 1;
        break;
      }
      association = no_replay ? NULL :
                    oscore_find_association(session, &pdu_token);
      if (association) {
        association->is_observe = coap_decode_var_bytes(coap_opt_value(opt),
                                                        coap_opt_length(opt)) ==
                                  COAP_OBSERVE_ESTABLISH;
        association = NULL;
      }
    /* Fall Through */
    default:
      if (!coap_insert_option(decrypt_pdu,
                              opt_iter.number,
                              coap_opt_length(opt),
                              coap_opt_value(opt))) {
        if (!coap_request)
          coap_handle_event_lkd(session->context,
                                COAP_EVENT_OSCORE_INTERNAL_ERROR,
                                session);
        goto error;
      }
      break;
    }
  }
  if (!coap_request && !doing_resp_observe) {
    if (association) {
      association->is_observe = 0;
    }
  }
  /* Need to copy across any data */
  if (opt_iter.length > 0 && opt_iter.next_option &&
      opt_iter.next_option[0] == COAP_PAYLOAD_START) {
    plain_pdu->data = &opt_iter.next_option[1];
    if (!coap_add_data(decrypt_pdu,
                       plain_pdu->used_size -
                       (plain_pdu->data - plain_pdu->token),
                       plain_pdu->data)) {
      if (!coap_request)
        coap_handle_event_lkd(session->context,
                              COAP_EVENT_OSCORE_INTERNAL_ERROR,
                              session);
      goto error;
    }
  }
  coap_delete_pdu_lkd(plain_pdu);
  plain_pdu = NULL;

  /* Make sure headers are correctly set up */
  if (!coap_pdu_encode_header(decrypt_pdu, session->proto)) {
    if (!coap_request)
      coap_handle_event_lkd(session->context,
                            COAP_EVENT_OSCORE_INTERNAL_ERROR,
                            session);
    goto error;
  }

  if (!no_replay && session->b_2_step != COAP_OSCORE_B_2_NONE) {
    session->b_2_step = COAP_OSCORE_B_2_NONE;
    coap_log_oscore("Appendix B.2 client finished\n");
    if (session->b_2_retransmit_token) {
      coap_update_token(decrypt_pdu, session->b_2_retransmit_token->length,
                        session->b_2_retransmit_token->s);
      coap_delete_str_const(session->b_2_retransmit_token);
      session->b_2_retransmit_token = NULL;
    }
  }
#if COAP_CLIENT_SUPPORT
  if (decrypt_pdu->code == COAP_RESPONSE_CODE(401) &&
      (opt = coap_check_option(decrypt_pdu, COAP_OPTION_ECHO, &opt_iter))) {
    /* Server is requesting Echo refresh check */
    coap_cancel_all_messages(session->context,
                             session,
                             &pdu->actual_token);
    if (!sent_pdu) {
      coap_lg_crcv_t *lg_crcv = coap_find_lg_crcv(session, pdu);

      if (lg_crcv)
        sent_pdu = lg_crcv->sent_pdu;
    }
    if (sent_pdu) {
      coap_send_ack_lkd(session, pdu);
      coap_log_debug("PDU requesting re-transmit\n");
      coap_show_pdu(COAP_LOG_DEBUG, decrypt_pdu);
      coap_log_oscore("RFC9175 retransmit pdu\n");
      /* Do not care if this fails */
      if (coap_retransmit_oscore_pdu(session, sent_pdu, opt) != COAP_INVALID_MID) {
        session->doing_b_1_2 = 1;
      }
      goto error_no_ack;
    }
  } else if (!no_replay && session->doing_b_1_2) {
    coap_lg_crcv_t *lg_crcv = coap_find_lg_crcv(session, pdu);

    if (lg_crcv) {
      if (!coap_binary_equal(&decrypt_pdu->actual_token, lg_crcv->app_token)) {
        coap_update_token(decrypt_pdu, lg_crcv->app_token->length, lg_crcv->app_token->s);
      }
    }
    session->doing_b_1_2 = 0;
  }
#endif /* COAP_CLIENT_SUPPORT */
  if (coap_request) {
    if (cose->key_id.s) {
      decrypt_pdu->oscore_kid = coap_new_bin_const(cose->key_id.s,
                                                   cose->key_id.length);
      if (!decrypt_pdu->oscore_kid)
        goto error;
    }
    if (cose->kid_context.s) {
      decrypt_pdu->oscore_kid_context =
          coap_new_bin_const(cose->kid_context.s, cose->kid_context.length);
      if (!decrypt_pdu->oscore_kid_context)
        goto error;
    }
  }
  if (association && association->is_observe == 0)
    oscore_delete_association(session, association);
  return decrypt_pdu;

error:
  if (!no_replay)
    coap_send_ack_lkd(session, pdu);
error_no_ack:
  /* To be done first, as the association can be the last user of the context */
  if (b_2_updated_ctx)
    oscore_update_ctx(b_2_updated_ctx, b_2_prev_id_context);
  if (!verified)
    session->b_2_step = b_2_prev_step;
  if (decrypt_request_association) {
    oscore_delete_association(session, decrypt_request_association);
    decrypt_request_association = NULL;
  }
  if (association && association->is_observe == 0)
    oscore_delete_association(session, association);
  if (b_2_new_ctx)
    oscore_remove_context(session->context, b_2_new_ctx);
  coap_delete_pdu_lkd(decrypt_pdu);
  coap_delete_pdu_lkd(plain_pdu);
  return NULL;
}

typedef enum {
  COAP_ENC_ASCII = 0x001,
  COAP_ENC_HEX = 0x002,
#if COAP_OSCORE_GROUP_SUPPORT
  COAP_ENC_PUB_RAW = 0x004,
  COAP_ENC_PUB_ASN1 = 0x008,
  COAP_ENC_PUB_FILE_PEM = 0x010,
  COAP_ENC_PUB_CCS = 0x020,
  COAP_ENC_PRI_RAW = 0x040,
  COAP_ENC_PRI_ASN1 = 0x080,
  COAP_ENC_PRI_FILE_PEM = 0x100,
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  COAP_ENC_CONFIG = 0x0200,
  COAP_ENC_INTEGER = 0x400,
  COAP_ENC_TEXT = 0x800,
  COAP_ENC_BOOL = 0x1000,
  COAP_ENC_UNSIGNED64 = 0x2000,
  COAP_ENC_LAST
} coap_oscore_coding_t;

#undef TEXT_MAPPING
#define TEXT_MAPPING(t, v)                     \
  { { sizeof(#t)-1, (const uint8_t *)#t }, v }

static struct coap_oscore_encoding_t {
  coap_str_const_t name;
  coap_oscore_coding_t encoding;
} oscore_encoding[] = {
  TEXT_MAPPING(ascii, COAP_ENC_ASCII),
  TEXT_MAPPING(hex, COAP_ENC_HEX),
#if COAP_OSCORE_GROUP_SUPPORT
  TEXT_MAPPING(pub_raw, COAP_ENC_PUB_RAW),
  TEXT_MAPPING(pub_asn1, COAP_ENC_PUB_ASN1),
  TEXT_MAPPING(pub_file_pem, COAP_ENC_PUB_FILE_PEM),
  TEXT_MAPPING(pub_ccs, COAP_ENC_PUB_CCS),
  TEXT_MAPPING(pri_raw, COAP_ENC_PRI_RAW),
  TEXT_MAPPING(pri_asn1, COAP_ENC_PRI_ASN1),
  TEXT_MAPPING(pri_file_pem, COAP_ENC_PRI_FILE_PEM),
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  TEXT_MAPPING(config, COAP_ENC_CONFIG),
  TEXT_MAPPING(integer, COAP_ENC_INTEGER),
  TEXT_MAPPING(unsigned64, COAP_ENC_UNSIGNED64),
  TEXT_MAPPING(text, COAP_ENC_TEXT),
  TEXT_MAPPING(bool, COAP_ENC_BOOL),
  {{0, NULL}, COAP_ENC_LAST}
};

typedef struct {
  coap_oscore_coding_t encoding;
  const char *encoding_name;
  union {
    int value_int;
    uint64_t value_int64;
    coap_bin_const_t *value_bin;
#if COAP_OSCORE_GROUP_SUPPORT
    coap_crypto_cred_t *value_cred;
    coap_crypto_pri_key_t *value_pri;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    coap_str_const_t value_str;
  } u;
} oscore_value_t;

/*
 * Return 1 if hex character
 *        0 not hex character
 */
static int
hex_to_char(char c, uint8_t *value) {
  if ('a' <= c && c <= 'f') {
    *value = c - 'a' + 10;
  } else if ('A' <= c && c <= 'F') {
    *value = c - 'A' + 10;
  } else if ('0' <= c && c <= '9') {
    *value = c - '0';
  } else {
    *value = 0;
    return 0;
  }
  return 1;
}

/* Parse the hex into binary */
static coap_bin_const_t *
parse_hex_bin(const char *begin, const char *end) {
  coap_binary_t *binary = NULL;
  size_t i;
  size_t o = 0;

  binary = coap_new_binary((end - begin) / 2);
  if (binary == NULL)
    goto bad_entry;
  for (i = 0; (i < (size_t)(end - begin)); i++) {
    while ((i < (size_t)(end - begin)) &&
           (begin[i] == '\r' || begin[i] == '\n' || begin[i] == ' ')) {
      i++;
    }
    if (i == (size_t)(end - begin))
      break;
    if (isxdigit((uint8_t)begin[i])) {
      uint8_t value;

      if (!hex_to_char(begin[i], &value)) {
        goto bad_entry;
      }
      binary->s[o] = value << 4;
      i++;
      while ((i < (size_t)(end - begin)) &&
             (begin[i] == '\r' || begin[i] == '\n' || begin[i] == ' ')) {
        i++;
      }
      if (i == (size_t)(end - begin))
        goto bad_entry;
      if (!hex_to_char(begin[i], &value)) {
        goto bad_entry;
      }
      binary->s[o++] += value;
    } else {
      break;
    }
  }
  if (i != (size_t)(end - begin))
    goto bad_entry;
  return (coap_bin_const_t *)binary;

bad_entry:
  coap_delete_binary(binary);
  return NULL;
}

#if COAP_OSCORE_GROUP_SUPPORT
static int
coap_crypto_read_ccs_public_cred(coap_bin_const_t *binary,
                                 coap_crypto_cred_t **public) {
  int64_t mm = 0;
  int64_t nn = 0;
  int64_t oo = 0;
  size_t m;
  size_t n;
  size_t o;
  const uint8_t *data = binary->s;
  size_t data_len = binary->length;
  int8_t ok;
  size_t map_count_m;
  size_t map_count_n;
  size_t map_count_o;
  size_t elem_size;
  uint8_t elem = oscore_cbor_get_next_element(&data, &data_len);
  coap_crypto_cred_t *local = NULL;

  if (elem != CBOR_MAP)
    goto error;

  local = coap_malloc_type(COAP_STRING, sizeof(coap_crypto_cred_t));
  if (local == NULL)
    goto error;
  memset(local, 0, sizeof(coap_crypto_cred_t));

  if (oscore_cbor_get_length_checked(&data, &data_len, &map_count_m) != 0 ||
      map_count_m > data_len / 2)
    goto error;
  for (m = 0; m < map_count_m; m++) {
    ok = oscore_cbor_get_number(&data, &data_len, &mm);
    if (ok != 0)
      goto error;
    switch (mm) {
    case 1: /* Issuer */
    case 2: /* Subject */
    case 3: /* Audience */
      /* text string */
      elem = oscore_cbor_get_next_element(&data, &data_len);
      if (elem != CBOR_TEXT_STRING)
        goto error;
      if (oscore_cbor_get_length_checked(&data, &data_len, &elem_size) != 0 ||
          elem_size > data_len)
        goto error;
      data += elem_size;
      data_len -= elem_size;
      break;
    case 4: /* Expiration Time */
    case 5: /* Not Before */
    case 6: /* Issued At */
      /* integer or floating-point number (RFC 8392 NumericDate) */
      elem = oscore_cbor_get_next_element(&data, &data_len);
      if (elem == CBOR_UNSIGNED_INTEGER || elem == CBOR_NEGATIVE_INTEGER) {
        uint64_t ts_val = 0;
        if (oscore_cbor_get_element_size_checked(&data, &data_len, &ts_val) != 0)
          goto error;
      } else if (elem == CBOR_FLOATING_POINT) {
        uint8_t ai = data[0] & 0x1f;
        size_t float_len;
        if (ai == 0x19)
          float_len = 3;
        else if (ai == 0x1a)
          float_len = 5;
        else if (ai == 0x1b)
          float_len = 9;
        else
          goto error;
        if (data_len < float_len)
          goto error;
        data += float_len;
        data_len -= float_len;
      } else {
        goto error;
      }
      break;
    case 7: /* CWT ID */
      /* byte string */
      elem = oscore_cbor_get_next_element(&data, &data_len);
      if (elem != CBOR_BYTE_STRING)
        goto error;
      if (oscore_cbor_get_length_checked(&data, &data_len, &elem_size) != 0 ||
          elem_size > data_len)
        goto error;
      data += elem_size;
      data_len -= elem_size;
      break;
    case 8: /* Confirmation */
      /* map */
      elem = oscore_cbor_get_next_element(&data, &data_len);
      if (elem != CBOR_MAP)
        goto error;
      if (oscore_cbor_get_length_checked(&data, &data_len, &map_count_n) != 0 ||
          map_count_n > data_len / 2)
        goto error;
      for (n = 0; n < map_count_n; n++) {
        ok = oscore_cbor_get_number(&data, &data_len, &nn);
        if (ok != 0)
          goto error;
        switch (nn) {
        case 1: /* COSE_key */
          /* map */
          elem = oscore_cbor_get_next_element(&data, &data_len);
          if (elem != CBOR_MAP)
            goto error;
          if (oscore_cbor_get_length_checked(&data, &data_len, &map_count_o) != 0 ||
              map_count_o > data_len / 2)
            goto error;
          for (o = 0; o < map_count_o; o++) {
            ok = oscore_cbor_get_number(&data, &data_len, &oo);
            if (ok != 0)
              goto error;
            switch (oo) {
            case 1: /* kty */
              ok = oscore_cbor_get_number(&data, &data_len, &oo);
              if (ok != 0)
                goto error;
              local->cred_kty = oo;
              break;
            case 3: /* alg */
              ok = oscore_cbor_get_number(&data, &data_len, &oo);
              if (ok != 0)
                goto error;
              local->cred_alg = oo;
              break;
            case -1: /* crv */
              ok = oscore_cbor_get_number(&data, &data_len, &oo);
              if (ok != 0)
                goto error;
              local->cred_crv = oo;
              break;
            case -2: /* X */
              elem = oscore_cbor_get_next_element(&data, &data_len);
              if (elem != CBOR_BYTE_STRING)
                goto error;
              if (oscore_cbor_get_length_checked(&data, &data_len, &elem_size) != 0 ||
                  elem_size > data_len)
                goto error;
              /* Duplicates not on */
              if (local->pub_raw)
                goto error;
              local->pub_raw = coap_new_bin_const(data, elem_size);
              if (!local->pub_raw)
                goto error;
              data += elem_size;
              data_len -= elem_size;
              break;
            default:
              coap_log_warn("coap_crypto_read_ccs_public_cred: COSE_Key %" PRIi64 " not supported\n", oo);
              goto error;
            }
          }
          break;
        case 2: /* Encrypted_COSE_Key */
        case 3: /* kid */
        default:
          coap_log_warn("coap_crypto_read_ccs_public_cred: CWT Confirmation Claim %" PRIi64
                        " not supported\n", nn);
          goto error;
        }
      }
      if (local->cred_kty == COSE_KTY_OKP &&
          local->cred_crv == COSE_CURVE_ED25519 &&
          local->pub_raw && local->pub_raw->length == 32) {
        /* SubjectPublicKeyInfo for an Ed25519 key (RFC 8410) */
        static const uint8_t spki_ed25519[] = {
          0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
          0x70, 0x03, 0x21, 0x00
        };
        coap_binary_t *der = coap_new_binary(sizeof(spki_ed25519) +
                                             local->pub_raw->length);
        coap_crypto_cred_t *cred = NULL;

        if (!der)
          goto error;
        memcpy(der->s, spki_ed25519, sizeof(spki_ed25519));
        memcpy(der->s + sizeof(spki_ed25519), local->pub_raw->s,
               local->pub_raw->length);
        /* der always gets deleted in coap_crypto_read_asn1_public_cred() */
        if (!coap_crypto_read_asn1_public_cred((coap_bin_const_t *)der, &cred))
          goto error;
        /*
         * RFC 10021 Sections 2.4 and 3.4: the
         * 'sender_cred' and 'gm_cred' of the external_aad are the original
         * binary representation of the authentication credential, i.e. the
         * CCS exactly as provided, not a re-encoding of the COSE Key.
         */
        cred->auth_cred = binary;
        cred->cred_type = OSCORE_AUTH_CRED_CCS;
        cred->cred_kty = local->cred_kty;
        cred->cred_crv = local->cred_crv;
        cred->cred_alg = local->cred_alg;
        coap_delete_bin_const(local->pub_raw);
        coap_free_type(COAP_STRING, local);
        *public = cred;
        return 1;
      }
      coap_log_warn("coap_crypto_read_ccs_public_cred: Not all of kty, crv and public_key defined\n");
      goto error;
    default:
      coap_log_warn("coap_crypto_read_ccs_public_cred: CBOR Web Token (CWT) Claims %" PRIi64
                    " not supported\n", mm);
      goto error;
    }
  }
error:
  coap_delete_bin_const(binary);
  if (local) {
    coap_delete_bin_const(local->auth_cred);
    coap_delete_bin_const(local->pub_der);
    coap_delete_bin_const(local->pub_raw);
    coap_free_type(COAP_STRING, local);
  }
  return 0;
}
#endif /* COAP_OSCORE_GROUP_SUPPORT */

/*
 * Break up each OSCORE Configuration line entry into the 3 parts which
 * are comma separated
 *
 * keyword,encoding,value
 */
static int
get_split_entry(const char **start,
                size_t size,
                coap_str_const_t *keyword,
                oscore_value_t *value,
                cose_curve_t sign_curve) {
  const char *begin = *start;
  const char *keep_start = *start;
  const char *end;
  const char *kend;
  const char *tend;
  const char *split;
  size_t i;
  size_t len;
#if COAP_OSCORE_GROUP_SUPPORT
  coap_bin_const_t *binary = NULL;
  coap_binary_t *asn1;
  coap_string_t *file_name = NULL;
  coap_crypto_cred_t *cred;
  coap_crypto_pri_key_t *pri_key;
#else /* !COAP_OSCORE_GROUP_SUPPORT */
  (void)sign_curve;
#endif /* !COAP_OSCORE_GROUP_SUPPORT */

retry:
  kend = end = memchr(begin, '\n', size);
  if (end == NULL)
    return 0;

  /* Check for multi-line */
  if ((tend = memchr(begin, '"', end - begin))) {
    /* See if " terminator is on the same line */
    if (!memchr(tend + 1, '"', end - tend -1)) {
      /* Over multiple lines */
      kend = end = memchr(end, '"', size - (end - begin));
      if (end == NULL)
        return 0;
      kend = end = memchr(kend, '\n', size - (kend - begin));
      if (end == NULL)
        return 0;
    }
  }

  /* Track beginning of next line */
  *start = end + 1;
  if (end > begin && end[-1] == '\r')
    end--;

  if (begin[0] == '#' || (end - begin) == 0) {
    /* Skip comment / blank line */
    size -= kend - begin + 1;
    begin = *start;
    keep_start = *start;
    goto retry;
  }

  /* Get in the keyword */
  split = memchr(begin, ',', end - begin);
  if (split == NULL)
    goto bad_entry;

  keyword->s = (const uint8_t *)begin;
  keyword->length = split - begin;

  begin = split + 1;
  if ((end - begin) == 0)
    goto bad_entry;
  /* Get in the encoding */
  split = memchr(begin, ',', end - begin);
  if (split == NULL)
    goto bad_entry;

  for (i = 0; oscore_encoding[i].name.s; i++) {
    coap_str_const_t temp = { split - begin, (const uint8_t *)begin };

    if (coap_string_equal(&temp, &oscore_encoding[i].name)) {
      value->encoding = oscore_encoding[i].encoding;
      value->encoding_name = (const char *)oscore_encoding[i].name.s;
      break;
    }
  }
  if (oscore_encoding[i].name.s == NULL)
    goto bad_entry;

  begin = split + 1;
  if ((end - begin) == 0)
    goto bad_entry;
  /* Get in the keyword's value */
  if (value->encoding == COAP_ENC_CONFIG && begin[0] == '\'') {
    split = memchr(&begin[1], '\'', size - (begin - keep_start) - 1);
    if (split == NULL)
      goto bad_entry;
    end = memchr(split, '\n', size - (split - keep_start));
    if (end == NULL)
      return 0;
    *start = end + 1;
    end = split;
    begin++;
  } else {
    if (begin[0] == '"') {
      split = memchr(&begin[1], '"', end - split - 1);
      if (split == NULL)
        goto bad_entry;
      end = split;
      begin++;
    }
  }
  switch (value->encoding) {
  case COAP_ENC_CONFIG:
  case COAP_ENC_ASCII:
    value->u.value_bin =
        coap_new_bin_const((const uint8_t *)begin, end - begin);
    if (value->u.value_bin == NULL)
      goto bad_entry;
    break;
  case COAP_ENC_HEX:
    /* Parse the hex into binary */
    value->u.value_bin = parse_hex_bin(begin, end);
    if (value->u.value_bin == NULL)
      goto bad_entry;
    break;
#if COAP_OSCORE_GROUP_SUPPORT
  case COAP_ENC_PUB_FILE_PEM:
    /* Need NULL terminated file name */
    file_name = coap_new_string(end - begin);
    if (file_name == NULL)
      goto bad_file;
    memcpy(file_name->s, begin, end - begin);
    if (coap_crypto_read_pem_public_cred((const char *)file_name->s, &cred) ==
        0) {
      goto bad_file;
    }
    value->u.value_cred = cred;
    coap_delete_string(file_name);
    break;
  case COAP_ENC_PRI_FILE_PEM:
    /* Need NULL terminated file name */
    file_name = coap_new_string(end - begin);
    if (file_name == NULL)
      goto bad_file;
    memcpy(file_name->s, begin, end - begin);
    if (coap_crypto_read_pem_private_key((const char *)file_name->s,
                                         &pri_key) == 0) {
      goto bad_file;
    }
    value->u.value_pri = pri_key;
    coap_delete_string(file_name);
    break;
  case COAP_ENC_PUB_ASN1:
    /* Parse the hex into binary */
    binary = parse_hex_bin(begin, end);
    if (binary == NULL)
      goto bad_entry;
    /* binary alwayes gets deleted in coap_crypto_read_asn1_public_cred() */
    if (coap_crypto_read_asn1_public_cred(binary, &cred) == 0) {
      goto bad_entry;
    }
    value->u.value_cred = cred;
    break;
  case COAP_ENC_PRI_ASN1:
    /* Parse the hex into binary */
    binary = parse_hex_bin(begin, end);
    if (binary == NULL)
      goto bad_entry;
    /* binary alwayes gets deleted in coap_crypto_read_asn1_private_key() */
    if (coap_crypto_read_asn1_private_key(binary, &pri_key) == 0) {
      goto bad_entry;
    }
    value->u.value_pri = pri_key;
    break;
  case COAP_ENC_PUB_RAW:
    /* Parse the hex into binary */
    binary = parse_hex_bin(begin, end);
    if (binary == NULL)
      goto bad_entry;
    /* binary alwayes gets deleted in coap_crypto_read_raw_public_cred() */
    if (coap_crypto_read_raw_public_cred(sign_curve,
                                         binary,
                                         &cred) == 0) {
      goto bad_entry;
    }
    value->u.value_cred = cred;
    break;
  case COAP_ENC_PRI_RAW:
    if (sign_curve == 0)
      goto bad_order;
    /* Parse the hex into binary */
    binary = parse_hex_bin(begin, end);
    if (binary == NULL)
      goto bad_entry;
    asn1 = coap_asn1_pri_key(sign_curve, binary);
    coap_delete_bin_const(binary);
    if (asn1 == NULL)
      goto bad_entry;
    binary = (coap_bin_const_t *)asn1;
    /* binary alwayes gets deleted in coap_crypto_read_asn1_private_key() */
    if (coap_crypto_read_asn1_private_key(binary, &pri_key) == 0) {
      goto bad_entry;
    }
    value->u.value_pri = pri_key;
    break;
  case COAP_ENC_PUB_CCS:
    /* Parse the hex into binary */
    binary = parse_hex_bin(begin, end);
    if (binary == NULL)
      goto bad_entry;
    /* binary alwayes gets deleted in coap_crypto_read_ccs_public_cred() */
    if (coap_crypto_read_ccs_public_cred(binary,
                                         &cred) == 0) {
      goto bad_entry;
    }
    value->u.value_cred = cred;
    break;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  case COAP_ENC_INTEGER:
    value->u.value_int = atoi(begin);
    break;
  case COAP_ENC_UNSIGNED64: {
    value->u.value_int64 = strtoull(begin, NULL, 10);
    break;
  }
  case COAP_ENC_TEXT:
    value->u.value_str.s = (const uint8_t *)begin;
    value->u.value_str.length = end - begin;
    break;
  case COAP_ENC_BOOL:
    len = (size_t)(end - begin);
    if (len == 4 && memcmp("true", begin, len) == 0)
      value->u.value_int = 1;
    else if (len == 5 && memcmp("false", begin, len) == 0)
      value->u.value_int = 0;
    else
      goto bad_entry;
    break;
  case COAP_ENC_LAST:
  default:
    goto bad_entry;
  }
  return 1;

bad_entry:
  coap_log_warn("oscore_conf: Unrecognized configuration entry '%.*s'\n",
                (int)(end - begin),
                begin);
  return -1;

#if COAP_OSCORE_GROUP_SUPPORT
bad_file:
  if (file_name) {
    coap_log_warn("oscore_conf: Bad configuration file_pem entry '%.*s'\n",
                  (int)file_name->length,
                  file_name->s);
    coap_delete_string(file_name);
  }
  return 0;
bad_order:
  coap_log_warn("oscore_conf: RAW private key must be defined after public key\n");
  return 0;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
}

#undef CONFIG_ENTRY
#define CONFIG_ENTRY(n, e, t)                          \
  { { sizeof(#n)-1, (const uint8_t *)#n }, e,          \
    offsetof(coap_oscore_conf_t, n), t }

#undef CONFIG_SND_ENTRY
#define CONFIG_SND_ENTRY(n, e, t)                      \
  { { sizeof(#n)-1, (const uint8_t *)#n }, e,          \
    offsetof(coap_oscore_snd_conf_t, n), t }

#undef CONFIG_RCP_ENTRY
#define CONFIG_RCP_ENTRY(n, e, t)                      \
  { { sizeof(#n)-1, (const uint8_t *)#n }, e,          \
    offsetof(coap_oscore_rcp_conf_t, n), t }

#undef CONFIG_DUMMY_ENTRY
#define CONFIG_DUMMY_ENTRY(n, e, t)                    \
  {  { sizeof(#n)-1, (const uint8_t *)#n }, e, 0, t }

typedef struct oscore_text_mapping_t {
  coap_str_const_t text;
  int value;
} oscore_text_mapping_t;

/* Naming as per https://www.iana.org/assignments/cose/cose.xhtml#algorithms */
static oscore_text_mapping_t text_aead_alg[] = {
  TEXT_MAPPING(AES-CCM-16-64-128, COSE_ALGORITHM_AES_CCM_16_64_128),
  TEXT_MAPPING(AES-CCM-16-64-256, COSE_ALGORITHM_AES_CCM_16_64_256),
  {{0, NULL}, 0}
};

static oscore_text_mapping_t text_hkdf_alg[] = {
  TEXT_MAPPING(direct+HKDF-SHA-256, COSE_HKDF_ALG_HKDF_SHA_256),
  {{0, NULL}, 0}
};

#if COAP_OSCORE_GROUP_SUPPORT
static oscore_text_mapping_t text_alg_signature[] = {
  TEXT_MAPPING(EdDSA, COSE_ALGORITHM_EDDSA),
  {{0, NULL}, 0}
};

static oscore_text_mapping_t text_sign_curve[] = {
  TEXT_MAPPING(Ed25519, COSE_CURVE_ED25519),
  TEXT_MAPPING(X25519, COSE_CURVE_X25519),
  {{0, NULL}, 0}
};

static oscore_text_mapping_t text_alg_pairwise[] = {
  TEXT_MAPPING(ECDH-SS + HKDF-256, COSE_ALGORITHM_ECDH_SS_HKDF_256),
  {{0, NULL}, 0}
};

/*
static oscore_text_mapping_t text_auth_cred_fmt[] = {
  TEXT_MAPPING(CTW, OSCORE_AUTH_CRED_CWT),
  TEXT_MAPPING(CSS, OSCORE_AUTH_CRED_CCS),
  TEXT_MAPPING(X509, OSCORE_AUTH_CRED_X509),
  TEXT_MAPPING(C509, OSCORE_AUTH_CRED_C509),
  {{0, NULL}, 0}
};
*/
#endif /* COAP_OSCORE_GROUP_SUPPORT */

typedef struct oscore_config_t {
  coap_str_const_t str_keyword;
  coap_oscore_coding_t encoding;
  size_t offset;
  oscore_text_mapping_t *text_mapping;
} oscore_config_t;

static oscore_config_t oscore_config[] = {
  CONFIG_ENTRY(aead_alg, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_aead_alg),
  CONFIG_ENTRY(hkdf_alg, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_hkdf_alg),
  CONFIG_ENTRY(master_secret, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),
  CONFIG_ENTRY(master_salt, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),
  CONFIG_ENTRY(id_context, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),

  CONFIG_DUMMY_ENTRY(sender_id, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),

  CONFIG_DUMMY_ENTRY(recipient_id, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),

  CONFIG_ENTRY(replay_window, COAP_ENC_INTEGER, NULL),
  CONFIG_ENTRY(ssn_freq, COAP_ENC_INTEGER, NULL),
  CONFIG_ENTRY(rfc8613_b_1_2, COAP_ENC_BOOL, NULL),
  CONFIG_ENTRY(rfc8613_b_2, COAP_ENC_BOOL, NULL),
  CONFIG_ENTRY(break_sender_key, COAP_ENC_BOOL, NULL),
  CONFIG_ENTRY(break_recipient_key, COAP_ENC_BOOL, NULL),
  CONFIG_DUMMY_ENTRY(complex_sender, COAP_ENC_CONFIG, NULL),
  CONFIG_DUMMY_ENTRY(complex_recipient, COAP_ENC_CONFIG, NULL),
#if COAP_OSCORE_GROUP_SUPPORT
//  CONFIG_ENTRY(auth_cred_fmt, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_auth_cred_fmt),
//  CONFIG_ENTRY(group_name, COAP_ENC_ASCII, NULL),
  CONFIG_DUMMY_ENTRY(complex_sender, COAP_ENC_CONFIG, NULL),
  CONFIG_DUMMY_ENTRY(complex_recipient, COAP_ENC_CONFIG, NULL),
  CONFIG_ENTRY(cred_fmt, COAP_ENC_INTEGER, NULL),

  CONFIG_ENTRY(alg_group_enc, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_aead_alg),
  CONFIG_ENTRY(alg_signature, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_alg_signature),
  CONFIG_ENTRY(sign_curve, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_sign_curve),
  /*CONFIG_ENTRY(sign_params,   COAP_ENC_INTEGER | COAP_ENC_TEXT,
     text_alg_signature),*/
  CONFIG_ENTRY(ecdh_alg, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_sign_curve),
  /*CONFIG_ENTRY(ecdh_params,   COAP_ENC_INTEGER | COAP_ENC_TEXT,
     text_alg_signature),*/
  CONFIG_ENTRY(alg_pairwise_key_agreement, COAP_ENC_INTEGER | COAP_ENC_TEXT, text_alg_pairwise),
  CONFIG_ENTRY(
      gm_cred, COAP_ENC_PUB_ASN1 | COAP_ENC_PUB_FILE_PEM | COAP_ENC_PUB_CCS, NULL),
#endif /* COAP_OSCORE_GROUP_SUPPORT */
};

/* As per draft-ietf-ace-oscore-gm-admin 5.1.1 to provide group support */
static oscore_config_t oscore_snd_config[] = {
  CONFIG_SND_ENTRY(sender_id, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),
#if COAP_OSCORE_GROUP_SUPPORT
  CONFIG_SND_ENTRY(group_mode, COAP_ENC_BOOL, NULL),
  CONFIG_SND_ENTRY(pairwise_mode, COAP_ENC_BOOL, NULL),
  CONFIG_SND_ENTRY(
      gs_public_cred, COAP_ENC_PUB_ASN1 | COAP_ENC_PUB_FILE_PEM | COAP_ENC_PUB_CCS, NULL),
  CONFIG_SND_ENTRY(
      gs_private_key, COAP_ENC_PRI_ASN1 | COAP_ENC_PRI_FILE_PEM | COAP_ENC_PRI_RAW, NULL),
#endif /* COAP_OSCORE_GROUP_SUPPORT */
};

static oscore_config_t oscore_rcp_config[] = {
  CONFIG_RCP_ENTRY(recipient_id, COAP_ENC_HEX | COAP_ENC_ASCII, NULL),
  CONFIG_RCP_ENTRY(silent_server, COAP_ENC_BOOL, NULL),
  CONFIG_DUMMY_ENTRY(last_seq,       COAP_ENC_UNSIGNED64, NULL),
  CONFIG_DUMMY_ENTRY(sliding_window, COAP_ENC_UNSIGNED64, NULL),
#if COAP_OSCORE_GROUP_SUPPORT
  CONFIG_RCP_ENTRY(group_mode, COAP_ENC_BOOL, NULL),
  CONFIG_RCP_ENTRY(pairwise_mode, COAP_ENC_BOOL, NULL),
  CONFIG_RCP_ENTRY(silent_server, COAP_ENC_BOOL, NULL),
  CONFIG_RCP_ENTRY(
      gr_public_cred, COAP_ENC_PUB_ASN1 | COAP_ENC_PUB_FILE_PEM | COAP_ENC_PUB_CCS, NULL),
#endif /* COAP_OSCORE_GROUP_SUPPORT */
};

int
coap_delete_oscore_snd_conf(coap_oscore_snd_conf_t *snd_conf) {
  if (snd_conf == NULL)
    return 0;

  coap_delete_bin_const(snd_conf->sender_id);
#if COAP_OSCORE_GROUP_SUPPORT
  coap_crypto_delete_public_cred(snd_conf->gs_public_cred);
  coap_crypto_delete_private_key(snd_conf->gs_private_key);
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  coap_free_type(COAP_STRING, snd_conf);
  return 1;
}

int
coap_delete_oscore_rcp_conf(coap_oscore_rcp_conf_t *rcp_conf) {
  if (rcp_conf == NULL)
    return 0;

  coap_delete_bin_const(rcp_conf->recipient_id);
#if COAP_OSCORE_GROUP_SUPPORT
  coap_crypto_delete_public_cred(rcp_conf->gr_public_cred);
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  coap_free_type(COAP_STRING, rcp_conf);
  return 1;
}

int
coap_delete_oscore_conf(coap_oscore_conf_t *oscore_conf) {
  coap_oscore_rcp_conf_t *rcp_conf;
  if (oscore_conf == NULL)
    return 0;

  coap_delete_bin_const(oscore_conf->master_secret);
  coap_delete_bin_const(oscore_conf->master_salt);
  coap_delete_bin_const(oscore_conf->id_context);
  coap_delete_oscore_snd_conf(oscore_conf->sender);

  rcp_conf = oscore_conf->recipient_chain;
  while (rcp_conf) {
    coap_oscore_rcp_conf_t *rcp_next = rcp_conf->next_recipient;

    coap_delete_oscore_rcp_conf(rcp_conf);
    rcp_conf = rcp_next;
  }
#if COAP_OSCORE_GROUP_SUPPORT
  coap_crypto_delete_public_cred(oscore_conf->gm_cred);
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  coap_free_type(COAP_STRING, oscore_conf);
  return 1;
}

static void
cleanup_value(oscore_value_t *value) {
  switch (value->encoding) {
  case COAP_ENC_ASCII:
  case COAP_ENC_HEX:
  case COAP_ENC_CONFIG:
    coap_delete_bin_const(value->u.value_bin);
    break;
#if COAP_OSCORE_GROUP_SUPPORT
  case COAP_ENC_PUB_RAW:
  case COAP_ENC_PUB_ASN1:
  case COAP_ENC_PUB_FILE_PEM:
  case COAP_ENC_PUB_CCS:
    coap_crypto_delete_public_cred(value->u.value_cred);
    break;
  case COAP_ENC_PRI_RAW:
  case COAP_ENC_PRI_ASN1:
  case COAP_ENC_PRI_FILE_PEM:
    coap_crypto_delete_private_key(value->u.value_pri);
    break;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  case COAP_ENC_INTEGER:
  case COAP_ENC_TEXT:
  case COAP_ENC_BOOL:
  case COAP_ENC_UNSIGNED64:
  case COAP_ENC_LAST:
  default:
    break;
  }
}

static coap_oscore_snd_conf_t *
coap_parse_oscore_snd_conf_mem(coap_bin_const_t conf_mem) {
  const char *start = (const char *)conf_mem.s;
  const char *end = start + conf_mem.length;
  coap_str_const_t keyword;
  oscore_value_t value;
  coap_oscore_snd_conf_t *snd_conf;

  snd_conf = coap_malloc_type(COAP_STRING, sizeof(coap_oscore_snd_conf_t));
  if (snd_conf == NULL)
    return NULL;
  memset(snd_conf, 0, sizeof(coap_oscore_snd_conf_t));

  memset(&value, 0, sizeof(value));

#if COAP_OSCORE_GROUP_SUPPORT
  while (end > start &&
         get_split_entry(&start, end - start, &keyword, &value,
                         snd_conf->gs_public_cred ? snd_conf->gs_public_cred->sign_curve : 0) > 0)
#else /* ! COAP_OSCORE_GROUP_SUPPORT */
  while (end > start &&
         get_split_entry(&start, end - start, &keyword, &value, 0) > 0)
#endif /* ! COAP_OSCORE_GROUP_SUPPORT */
  {
    size_t i;
    size_t j;

    for (i = 0; i < sizeof(oscore_snd_config) / sizeof(oscore_snd_config[0]); i++) {
      if (coap_string_equal(&oscore_snd_config[i].str_keyword, &keyword) != 0 &&
          value.encoding & oscore_snd_config[i].encoding) {
        coap_bin_const_t *unused_check;

        switch (value.encoding) {
        case COAP_ENC_HEX:
        case COAP_ENC_ASCII:
          memcpy(&unused_check,
                 &(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 sizeof(unused_check));
          if (unused_check != NULL) {
            coap_log_warn("oscore_snd_conf: Keyword '%.*s' duplicated\n",
                          (int)keyword.length,
                          (const char *)keyword.s);
            coap_delete_bin_const(value.u.value_bin);
            goto error;
          }
          memcpy(&(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 &value.u.value_bin,
                 sizeof(value.u.value_bin));
          break;
#if COAP_OSCORE_GROUP_SUPPORT
        case COAP_ENC_PUB_RAW:
        case COAP_ENC_PUB_ASN1:
        case COAP_ENC_PUB_FILE_PEM:
        case COAP_ENC_PUB_CCS:
          memcpy(&unused_check,
                 &(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 sizeof(unused_check));
          if (unused_check != NULL) {
            coap_log_warn("oscore_snd_conf: Keyword '%.*s' duplicated\n",
                          (int)keyword.length,
                          (const char *)keyword.s);
            cleanup_value(&value);
            goto error;
          }
          memcpy(&(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 &value.u.value_cred,
                 sizeof(value.u.value_cred));
          break;
        case COAP_ENC_PRI_RAW:
        case COAP_ENC_PRI_ASN1:
        case COAP_ENC_PRI_FILE_PEM:
          memcpy(&unused_check,
                 &(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 sizeof(unused_check));
          if (unused_check != NULL) {
            coap_log_warn("oscore_snd_conf: Keyword '%.*s' duplicated\n",
                          (int)keyword.length,
                          (const char *)keyword.s);
            cleanup_value(&value);
            goto error;
          }
          memcpy(&(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 &value.u.value_pri,
                 sizeof(value.u.value_pri));
          break;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
        case COAP_ENC_INTEGER:
        case COAP_ENC_BOOL:
          memcpy(&(((char *)snd_conf)[oscore_snd_config[i].offset]),
                 &value.u.value_int,
                 sizeof(value.u.value_int));
          break;
        case COAP_ENC_TEXT:
          for (j = 0; oscore_snd_config[i].text_mapping[j].text.s != NULL; j++) {
            if (memcmp(value.u.value_str.s,
                       oscore_snd_config[i].text_mapping[j].text.s,
                       value.u.value_str.length) == 0) {
              memcpy(&(((char *)snd_conf)[oscore_snd_config[i].offset]),
                     &oscore_snd_config[i].text_mapping[j].value,
                     sizeof(oscore_snd_config[i].text_mapping[j].value));
              break;
            }
          }
          if (oscore_snd_config[i].text_mapping[j].text.s == NULL) {
            coap_log_warn("oscore_snd_conf: Keyword '%.*s': value '%.*s' unknown\n",
                          (int)keyword.length,
                          (const char *)keyword.s,
                          (int)value.u.value_str.length,
                          (const char *)value.u.value_str.s);
            goto error;
          }
          break;
        case COAP_ENC_CONFIG:
        case COAP_ENC_UNSIGNED64:
        case COAP_ENC_LAST:
        default:
          assert(0);
          break;
        }
        break;
      }
    }
    if (i == sizeof(oscore_snd_config) / sizeof(oscore_snd_config[0])) {
      coap_log_warn("oscore_snd_conf: Keyword '%.*s', type '%s' unknown\n",
                    (int)keyword.length,
                    (const char *)keyword.s,
                    value.encoding_name);
      cleanup_value(&value);
      goto error;
    }
  }
  if (!snd_conf->sender_id) {
    coap_log_warn("oscore_snd_conf: sender_id not defined\n");
    goto error;
  }
  if (snd_conf->sender_id->length > 7) {
    coap_log_warn("oscore_snd_conf: Maximum size of sender_id is 7 bytes\n");
    goto error;
  }
#if COAP_OSCORE_GROUP_SUPPORT
  if ((snd_conf->group_mode || snd_conf->pairwise_mode) &&
      (!snd_conf->gs_public_cred || !snd_conf->gs_private_key)) {
    coap_log_warn("oscore_snd_conf: group: One or more of"
                  " gs_public_cred and gs_private_key not defined\n");
    goto error;
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  return snd_conf;

error:
  coap_delete_oscore_snd_conf(snd_conf);
  return NULL;
}

static coap_oscore_rcp_conf_t *
coap_parse_oscore_rcp_conf_mem(coap_bin_const_t conf_mem) {
  const char *start = (const char *)conf_mem.s;
  const char *end = start + conf_mem.length;
  coap_str_const_t keyword;
  oscore_value_t value;
  coap_oscore_rcp_conf_t *rcp_conf;

  rcp_conf = coap_malloc_type(COAP_STRING, sizeof(coap_oscore_rcp_conf_t));
  if (rcp_conf == NULL)
    return NULL;
  memset(rcp_conf, 0, sizeof(coap_oscore_rcp_conf_t));

  memset(&value, 0, sizeof(value));
#if COAP_OSCORE_GROUP_SUPPORT
  /* Preset with defaults */
  rcp_conf->sign_curve = COSE_CURVE_ED25519;
#endif /* COAP_OSCORE_GROUP_SUPPORT */

#if COAP_OSCORE_GROUP_SUPPORT
  while (end > start &&
         get_split_entry(&start, end - start, &keyword, &value, rcp_conf->sign_curve) > 0)
#else /* !COAP_OSCORE_GROUP_SUPPORT */
  while (end > start &&
         get_split_entry(&start, end - start, &keyword, &value, 0) > 0)
#endif /* !COAP_OSCORE_GROUP_SUPPORT */
  {
    size_t i;
    size_t j;

    for (i = 0; i < sizeof(oscore_rcp_config) / sizeof(oscore_rcp_config[0]); i++) {
      if (coap_string_equal(&oscore_rcp_config[i].str_keyword, &keyword) != 0 &&
          value.encoding & oscore_rcp_config[i].encoding) {
        static coap_str_const_t coap_str_const_last_seq = COAP_DEFINE_STR_CONST("last_seq");
        static coap_str_const_t coap_str_const_sliding_window = COAP_DEFINE_STR_CONST("sliding_window");

        if (coap_string_equal(&coap_str_const_last_seq, &keyword)) {
          rcp_conf->last_seq = value.u.value_int64;
          rcp_conf->window_initialized = 1;
        } else if (coap_string_equal(&coap_str_const_sliding_window, &keyword)) {
          rcp_conf->sliding_window = value.u.value_int64;
          rcp_conf->window_initialized = 1;
        } else {
          coap_bin_const_t *unused_check;

          switch (value.encoding) {
          case COAP_ENC_HEX:
          case COAP_ENC_ASCII:
            memcpy(&unused_check,
                   &(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   sizeof(unused_check));
            if (unused_check != NULL) {
              coap_log_warn("oscore_rcp_conf: Keyword '%.*s' duplicated\n",
                            (int)keyword.length,
                            (const char *)keyword.s);
              coap_delete_bin_const(value.u.value_bin);
              goto error;
            }
            memcpy(&(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   &value.u.value_bin,
                   sizeof(value.u.value_bin));
            break;
#if COAP_OSCORE_GROUP_SUPPORT
          case COAP_ENC_PUB_RAW:
          case COAP_ENC_PUB_ASN1:
          case COAP_ENC_PUB_FILE_PEM:
          case COAP_ENC_PUB_CCS:
            memcpy(&unused_check,
                   &(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   sizeof(unused_check));
            if (unused_check != NULL) {
              coap_log_warn("oscore_rcp_conf: Keyword '%.*s' duplicated\n",
                            (int)keyword.length,
                            (const char *)keyword.s);
              cleanup_value(&value);
              goto error;
            }
            memcpy(&(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   &value.u.value_cred,
                   sizeof(value.u.value_cred));
            break;
          case COAP_ENC_PRI_RAW:
          case COAP_ENC_PRI_ASN1:
          case COAP_ENC_PRI_FILE_PEM:
            memcpy(&unused_check,
                   &(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   sizeof(unused_check));
            if (unused_check != NULL) {
              coap_log_warn("oscore_rcp_conf: Keyword '%.*s' duplicated\n",
                            (int)keyword.length,
                            (const char *)keyword.s);
              cleanup_value(&value);
              goto error;
            }
            memcpy(&(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   &value.u.value_pri,
                   sizeof(value.u.value_pri));
            break;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
          case COAP_ENC_INTEGER:
          case COAP_ENC_BOOL:
            memcpy(&(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                   &value.u.value_int,
                   sizeof(value.u.value_int));
            break;
          case COAP_ENC_TEXT:
            for (j = 0; oscore_rcp_config[i].text_mapping[j].text.s != NULL; j++) {
              if (memcmp(value.u.value_str.s,
                         oscore_rcp_config[i].text_mapping[j].text.s,
                         value.u.value_str.length) == 0) {
                memcpy(&(((char *)rcp_conf)[oscore_rcp_config[i].offset]),
                       &oscore_rcp_config[i].text_mapping[j].value,
                       sizeof(oscore_rcp_config[i].text_mapping[j].value));
                break;
              }
            }
            if (oscore_rcp_config[i].text_mapping[j].text.s == NULL) {
              coap_log_warn("oscore_rcp_conf: Keyword '%.*s': value '%.*s' unknown\n",
                            (int)keyword.length,
                            (const char *)keyword.s,
                            (int)value.u.value_str.length,
                            (const char *)value.u.value_str.s);
              goto error;
            }
            break;
          case COAP_ENC_CONFIG:
          case COAP_ENC_UNSIGNED64:
          case COAP_ENC_LAST:
          default:
            assert(0);
            break;
          }
        }
        break;
      }
    }
    if (i == sizeof(oscore_rcp_config) / sizeof(oscore_rcp_config[0])) {
      coap_log_warn("oscore_rcp_conf: Keyword '%.*s', type '%s' unknown\n",
                    (int)keyword.length,
                    (const char *)keyword.s,
                    value.encoding_name);
      cleanup_value(&value);
      goto error;
    }
  }
  if (!rcp_conf->recipient_id) {
    coap_log_warn("oscore_rcp_conf: recipient_id not defined\n");
    goto error;
  }
  if (rcp_conf->recipient_id->length > 7) {
    coap_log_warn("oscore_rcp_conf: Maximum size of recipient_id is 7 bytes\n");
    goto error;
  }
#if COAP_OSCORE_GROUP_SUPPORT
  if ((rcp_conf->group_mode || rcp_conf->pairwise_mode) &&
      !rcp_conf->gr_public_cred) {
    coap_log_warn("oscore_rcp_conf: group: gr_public_cred not defined\n");
    goto error;
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  return rcp_conf;

error:
  coap_delete_oscore_rcp_conf(rcp_conf);
  return NULL;
}

static coap_oscore_conf_t *
coap_parse_oscore_conf_mem(coap_str_const_t conf_mem) {
  const char *start = (const char *)conf_mem.s;
  const char *end = start + conf_mem.length;
  coap_str_const_t keyword;
  oscore_value_t value;
  coap_oscore_conf_t *oscore_conf;
  int split_ok = -1;

  oscore_conf = coap_malloc_type(COAP_STRING, sizeof(coap_oscore_conf_t));
  if (oscore_conf == NULL)
    return NULL;
  memset(oscore_conf, 0, sizeof(coap_oscore_conf_t));

  memset(&value, 0, sizeof(value));
  /* Preset with defaults RFC8612 3.2 */
  oscore_conf->replay_window = COAP_OSCORE_DEFAULT_REPLAY_WINDOW;
  oscore_conf->ssn_freq = 1;
  oscore_conf->aead_alg = COSE_ALGORITHM_AES_CCM_16_64_128;
  oscore_conf->hkdf_alg = COSE_HKDF_ALG_HKDF_SHA_256;

  oscore_conf->rfc8613_b_1_2 = 1;
  oscore_conf->rfc8613_b_2 = 0;
#if COAP_OSCORE_GROUP_SUPPORT
  oscore_conf->ecdh_alg = COSE_CURVE_ED25519;
  oscore_conf->alg_group_enc = COSE_ALGORITHM_AES_CCM_16_64_128;
  oscore_conf->alg_signature = COSE_ALGORITHM_EDDSA;
  oscore_conf->sign_curve = COSE_CURVE_ED25519;
  oscore_conf->alg_pairwise_key_agreement = COSE_ALGORITHM_ECDH_SS_HKDF_256;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  /* For debugging only */
  oscore_conf->break_sender_key = 0;
  oscore_conf->break_recipient_key = 0;

#if COAP_OSCORE_GROUP_SUPPORT
  while (end > start &&
         (split_ok = get_split_entry(&start, end - start, &keyword, &value, oscore_conf->sign_curve)) > 0)
#else /* ! COAP_OSCORE_GROUP_SUPPORT */
  while (end > start &&
         (split_ok = get_split_entry(&start, end - start, &keyword, &value, 0)) > 0)
#endif /* ! COAP_OSCORE_GROUP_SUPPORT */
  {
    size_t i;
    size_t j;

    for (i = 0; i < sizeof(oscore_config) / sizeof(oscore_config[0]); i++) {
      if (coap_string_equal(&oscore_config[i].str_keyword, &keyword) != 0 &&
          value.encoding & oscore_config[i].encoding) {
        static coap_str_const_t coap_str_const_sender_id = COAP_DEFINE_STR_CONST("sender_id");
        static coap_str_const_t coap_str_const_recipient_id = COAP_DEFINE_STR_CONST("recipient_id");

        if (coap_string_equal(&coap_str_const_sender_id, &keyword)) {
          if (value.u.value_bin->length > 7) {
            coap_log_warn("oscore_conf: Maximum size of sender_id is 7 bytes\n");
            goto error_free_value;
          }
          if (oscore_conf->sender) {
            coap_log_warn("oscore_conf: sender_id duplicated\n");
            goto error_free_value;
          }
          oscore_conf->sender = coap_malloc_type(COAP_STRING, sizeof(coap_oscore_snd_conf_t));
          if (!oscore_conf->sender)
            goto error_free_value;

          memset(oscore_conf->sender, 0, sizeof(coap_oscore_snd_conf_t));
          oscore_conf->sender->sender_id = value.u.value_bin;
        } else if (coap_string_equal(&coap_str_const_recipient_id, &keyword)) {
          coap_oscore_rcp_conf_t *rcp_conf;

          if (value.u.value_bin->length > 7) {
            coap_log_warn("oscore_conf: Maximum size of recipient_id is 7 bytes\n");
            goto error_free_value;
          }
          /* Special case as there are potentially multiple entries */
          rcp_conf = coap_malloc_type(COAP_STRING, sizeof(coap_oscore_rcp_conf_t));
          if (!rcp_conf)
            goto error_free_value;

          memset(rcp_conf, 0, sizeof(coap_oscore_rcp_conf_t));
          rcp_conf->recipient_id = value.u.value_bin;
          rcp_conf->next_recipient = oscore_conf->recipient_chain;
          oscore_conf->recipient_chain = rcp_conf;
        } else {
          coap_bin_const_t *unused_check;

          switch (value.encoding) {
          case COAP_ENC_CONFIG:
            if (keyword.length == sizeof("complex_sender") - 1 &&
                memcmp(keyword.s, "complex_sender", keyword.length) == 0) {
              coap_oscore_snd_conf_t *snd_conf =
                  coap_parse_oscore_snd_conf_mem(*value.u.value_bin);

              if (!snd_conf) {
                coap_log_warn("oscore_conf: Keyword '%.*s' invalid\n",
                              (int)keyword.length,
                              (const char *)keyword.s);
                goto error_free_value;
              }
#if COAP_OSCORE_GROUP_SUPPORT
              if (snd_conf->group_mode || snd_conf->pairwise_mode) {
                if (oscore_conf->cred_type != 0 &&
                    oscore_conf->cred_type != snd_conf->gs_public_cred->cred_type) {
                  coap_log_warn("oscore_conf: cred type different\n");
                  goto error_free_value;
                } else {
                  oscore_conf->cred_type = snd_conf->gs_public_cred->cred_type;
                }
              }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
              if (oscore_conf->sender) {
                coap_log_warn("oscore_conf: complex_sender duplicated\n");
                coap_delete_oscore_snd_conf(snd_conf);
                goto error_free_value;
              }
              oscore_conf->sender = snd_conf;
              coap_delete_bin_const(value.u.value_bin);
              break;
            }
            if (keyword.length == sizeof("complex_recipient") - 1 &&
                memcmp(keyword.s, "complex_recipient", keyword.length) == 0) {
              coap_oscore_rcp_conf_t *rcp_conf =
                  coap_parse_oscore_rcp_conf_mem(*value.u.value_bin);

              if (!rcp_conf) {
                coap_log_warn("oscore_conf: Keyword '%.*s' invalid\n",
                              (int)keyword.length,
                              (const char *)keyword.s);
                goto error_free_value;
              }
#if COAP_OSCORE_GROUP_SUPPORT
              if (rcp_conf->group_mode || rcp_conf->pairwise_mode) {
                if (oscore_conf->cred_type != 0 &&
                    oscore_conf->cred_type != rcp_conf->gr_public_cred->cred_type) {
                  coap_log_warn("oscore_conf: cred type different\n");
                  goto error_free_value;
                } else {
                  oscore_conf->cred_type = rcp_conf->gr_public_cred->cred_type;
                }
              }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
              rcp_conf->next_recipient = oscore_conf->recipient_chain;
              oscore_conf->recipient_chain = rcp_conf;
              coap_delete_bin_const(value.u.value_bin);
            }
            break;
          case COAP_ENC_ASCII:
          case COAP_ENC_HEX:
            memcpy(&unused_check,
                   &(((char *)oscore_conf)[oscore_config[i].offset]),
                   sizeof(unused_check));
            if (unused_check != NULL) {
              coap_log_warn("oscore_conf: Keyword '%.*s' duplicated\n",
                            (int)keyword.length,
                            (const char *)keyword.s);
              goto error_free_value;
            }
            memcpy(&(((char *)oscore_conf)[oscore_config[i].offset]),
                   &value.u.value_bin,
                   sizeof(value.u.value_bin));
            break;
#if COAP_OSCORE_GROUP_SUPPORT
          case COAP_ENC_PUB_RAW:
          case COAP_ENC_PUB_ASN1:
          case COAP_ENC_PUB_FILE_PEM:
          case COAP_ENC_PUB_CCS:
            memcpy(&unused_check,
                   &(((char *)oscore_conf)[oscore_config[i].offset]),
                   sizeof(unused_check));
            if (unused_check != NULL) {
              coap_log_warn("oscore_conf: Keyword '%.*s' duplicated\n",
                            (int)keyword.length,
                            (const char *)keyword.s);
              cleanup_value(&value);
              goto error;
            }
            memcpy(&(((char *)oscore_conf)[oscore_config[i].offset]),
                   &value.u.value_cred,
                   sizeof(value.u.value_cred));
            break;
          case COAP_ENC_PRI_RAW:
          case COAP_ENC_PRI_ASN1:
          case COAP_ENC_PRI_FILE_PEM:
            memcpy(&unused_check,
                   &(((char *)oscore_conf)[oscore_config[i].offset]),
                   sizeof(unused_check));
            if (unused_check != NULL) {
              coap_log_warn("oscore_conf: Keyword '%.*s' duplicated\n",
                            (int)keyword.length,
                            (const char *)keyword.s);
              cleanup_value(&value);
              goto error;
            }
            memcpy(&(((char *)oscore_conf)[oscore_config[i].offset]),
                   &value.u.value_pri,
                   sizeof(value.u.value_pri));
            break;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
          case COAP_ENC_INTEGER:
          case COAP_ENC_BOOL:
            memcpy(&(((char *)oscore_conf)[oscore_config[i].offset]),
                   &value.u.value_int,
                   sizeof(value.u.value_int));
            break;
          case COAP_ENC_TEXT:
            for (j = 0; oscore_config[i].text_mapping[j].text.s != NULL; j++) {
              if (coap_string_equal(&value.u.value_str,
                                    &oscore_config[i].text_mapping[j].text)) {
                memcpy(&(((char *)oscore_conf)[oscore_config[i].offset]),
                       &oscore_config[i].text_mapping[j].value,
                       sizeof(oscore_config[i].text_mapping[j].value));
                break;
              }
            }
            if (oscore_config[i].text_mapping[j].text.s == NULL) {
              coap_log_warn("oscore_conf: Keyword '%.*s': value '%.*s' unknown\n",
                            (int)keyword.length,
                            (const char *)keyword.s,
                            (int)value.u.value_str.length,
                            (const char *)value.u.value_str.s);
              goto error;
            }
            break;
          case COAP_ENC_UNSIGNED64:
          case COAP_ENC_LAST:
          default:
            assert(0);
            break;
          }
        }
        break;
      }
    }
    if (i == sizeof(oscore_config) / sizeof(oscore_config[0])) {
      coap_log_warn("oscore_conf: Keyword '%.*s', type '%s' unknown\n",
                    (int)keyword.length,
                    (const char *)keyword.s,
                    value.encoding_name);
error_free_value:
      cleanup_value(&value);
      goto error;
    }
  }
  if (split_ok == -1)
    goto error;
  if (!oscore_conf->master_secret) {
    coap_log_warn("oscore_conf: master_secret not defined\n");
    goto error;
  }
  if (!oscore_conf->sender) {
    coap_log_warn("oscore_conf: sender_id not defined\n");
    goto error;
  }
  return oscore_conf;

error:
  coap_delete_oscore_conf(oscore_conf);
  return NULL;
}

/*
 * The key, nonce and tag lengths of the AEAD algorithm drive the lengths of
 * the derived Sender Key, Recipient Key and Common IV.  Without them the
 * derivation produces zero length keys and oscore_generate_nonce() reads
 * past the end of the Common IV.
 *
 * Return 1 if the lengths are known, else 0.
 */
static int
coap_oscore_check_alg_lengths(cose_alg_t alg) {
  if (cose_key_len(alg) == 0 || cose_nonce_len(alg) == 0 ||
      cose_tag_len(alg) == 0) {
    coap_log_warn("COSE: Cipher Algorithm %d has no key, nonce or tag length\n",
                  alg);
    return 0;
  }
  return 1;
}

static oscore_ctx_t *
coap_oscore_init(coap_context_t *c_context, coap_oscore_conf_t *oscore_conf) {
  oscore_ctx_t *osc_ctx = NULL;

  if (!coap_crypto_check_cipher_alg(oscore_conf->aead_alg)) {
    coap_log_warn("COSE: Cipher Algorithm %d not supported\n",
                  oscore_conf->aead_alg);
    goto error;
  }
  if (!coap_oscore_check_alg_lengths(oscore_conf->aead_alg))
    goto error;
  if (!coap_crypto_check_hkdf_alg(oscore_conf->hkdf_alg)) {
    coap_log_warn("COSE: HKDF Algorithm %d not supported\n",
                  oscore_conf->hkdf_alg);
    goto error;
  }
#if COAP_OSCORE_GROUP_SUPPORT
  if (!coap_crypto_check_cipher_alg(oscore_conf->alg_group_enc)) {
    coap_log_warn("COSE: Group Encryption Algorithm %d not supported\n",
                  oscore_conf->alg_group_enc);
    goto error;
  }
  if (!coap_oscore_check_alg_lengths(oscore_conf->alg_group_enc))
    goto error;
  /* TODO Check other algs */
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  osc_ctx = oscore_derive_ctx(c_context, oscore_conf);
  if (!osc_ctx) {
    coap_log_crit("OSCORE: Could not create Security Context!\n");
    coap_delete_oscore_conf(oscore_conf);
    return NULL;
  }

  /* As all is stored in osc_ctx, oscore_conf is no longer needed */
  coap_free_type(COAP_STRING, oscore_conf);

  /* return default first context  */
  return osc_ctx;

error:
  /* Remove from linked chain */
  oscore_remove_context(c_context, osc_ctx);

  coap_delete_oscore_conf(oscore_conf);
  return NULL;
}

void
coap_delete_all_oscore(coap_context_t *c_context) {
  oscore_free_contexts(c_context);
}

void
coap_delete_oscore_associations(coap_session_t *session) {
  oscore_delete_server_associations(session);
}

void
coap_oscore_session_set_recipient_ctx(coap_session_t *session,
                                      oscore_recipient_ctx_t *recipient_ctx) {
  oscore_recipient_ctx_t *old_ctx;

  if (session == NULL || recipient_ctx == NULL)
    return;

  if (session->recipient_ctx == recipient_ctx) {
    /* already attached */
    return;
  }

  old_ctx = session->recipient_ctx;

  if (old_ctx != NULL) {
    coap_handle_event_lkd(session->context,
                          COAP_EVENT_OSCORE_RECIPIENT_CHANGED,
                          session);
  }

  /* attach recipient context */
  session->recipient_ctx = recipient_ctx;
  session->recipient_ctx->ref++;

  if (old_ctx != NULL) {
    oscore_release_recipient_ctx(&old_ctx);
  }
}

void
coap_oscore_association_set_recipient_ctx(oscore_association_t *association,
                                          oscore_recipient_ctx_t *recipient_ctx) {
  oscore_recipient_ctx_t *old_ctx;

  if (association == NULL)
    return;

  if (association->recipient_ctx == recipient_ctx)
    return;

  old_ctx = association->recipient_ctx;
  association->recipient_ctx = recipient_ctx;

  if (recipient_ctx != NULL)
    oscore_reference_recipient_ctx(recipient_ctx);

  if (old_ctx != NULL)
    oscore_release_recipient_ctx(&old_ctx);
}

coap_oscore_conf_t *
coap_new_oscore_conf(coap_str_const_t conf_mem,
                     coap_oscore_save_seq_num_t save_seq_num_func,
                     void *save_seq_num_func_param,
                     uint64_t start_seq_num) {
  coap_oscore_conf_t *oscore_conf = coap_parse_oscore_conf_mem(conf_mem);

  if (oscore_conf == NULL)
    return NULL;

  oscore_conf->save_seq_num_func = save_seq_num_func;
  oscore_conf->save_seq_num_func_param = save_seq_num_func_param;
  oscore_conf->start_seq_num = start_seq_num;
  coap_log_oscore("Start Seq no %" PRIu64 "\n", start_seq_num);
  return oscore_conf;
}

/*
 * Compute the size of the potential OSCORE overhead
 */
size_t
coap_oscore_overhead(coap_session_t *session, coap_pdu_t *pdu) {
  size_t overhead = 0;
  oscore_recipient_ctx_t *rcp_ctx = session->recipient_ctx;
  oscore_ctx_t *osc_ctx = rcp_ctx ? rcp_ctx->osc_ctx : NULL;
  coap_opt_iterator_t opt_iter;
  coap_opt_t *option;

  if (osc_ctx == NULL)
    return 0;

  /* Protected code held in inner PDU as token */
  overhead += 1;

  /* Observe option (creates inner and outer */
  option = coap_check_option(pdu, COAP_OPTION_OBSERVE, &opt_iter);
  if (option) {
    /* Assume delta is small */
    overhead += 2 + coap_opt_length(option);
  }

  /* Proxy URI option Split - covered by coap_rebuild_pdu_for_proxy () */

  /* OSCORE option */
  /* Option header */
  overhead += 1 +
              /* Partial IV (64 bits max)*/
              8 +
              /* kid context */
              (osc_ctx->id_context ? osc_ctx->id_context->length : 0) +
              /* kid */
              osc_ctx->sender_context->sender_id->length;

  /* AAD overhead */
  overhead += AES_CCM_TAG;

  /* Extended Token Overhead */
  if (session->max_token_size)
    overhead += session->max_token_size - pdu->actual_token.length;
  /* Signing Overhead */
#if COAP_OSCORE_GROUP_SUPPORT
  if (rcp_ctx && rcp_ctx->mode != OSCORE_MODE_SINGLE)
    overhead += osc_ctx->sender_context->sender_cred->wire_sign_size;
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  /* End of options marker */
  overhead += 1;

  return overhead;
}

COAP_API int
coap_new_oscore_recipient(coap_context_t *context,
                          coap_bin_const_t *recipient_id) {
  int ret;

  coap_lock_lock(return 0);
  ret = coap_new_oscore_recipient_lkd(context, recipient_id);
  coap_lock_unlock();
  return ret;
}

int
coap_new_oscore_recipient_lkd(coap_context_t *context,
                              coap_bin_const_t *recipient_id) {
  coap_oscore_rcp_conf_t *rcp_conf;
  oscore_recipient_ctx_t *rcp_ctx;

  coap_lock_check_locked();

  if (context->p_osc_ctx == NULL) {
    coap_delete_bin_const(recipient_id);
    return 0;
  }
  rcp_conf = coap_malloc_type(COAP_STRING, sizeof(coap_oscore_rcp_conf_t));
  if (rcp_conf == NULL) {
    coap_delete_bin_const(recipient_id);
    return 0;
  }
  memset(rcp_conf, 0, sizeof(coap_oscore_rcp_conf_t));
  rcp_conf->recipient_id = recipient_id;
  /* rcp_conf is released in oscore_add_recipient() */
  rcp_ctx = oscore_add_recipient(context->p_osc_ctx, rcp_conf, 0);
  if (rcp_ctx == NULL)
    return 0;
  return 1;
}

COAP_API int
coap_delete_oscore_recipient(coap_context_t *context,
                             coap_bin_const_t *recipient_id) {
  int ret;

  if (!context || !recipient_id)
    return 0;
  coap_lock_lock(return 0);
  ret = coap_delete_oscore_recipient_lkd(context, recipient_id);
  coap_lock_unlock();
  return ret;
}

int
coap_delete_oscore_recipient_lkd(coap_context_t *context,
                                 coap_bin_const_t *recipient_id) {
  coap_lock_check_locked();
  if (context->p_osc_ctx == NULL)
    return 0;
  return oscore_delete_recipient(context->p_osc_ctx, recipient_id);
}

void
coap_oscore_register_external_handlers(coap_context_t                       *context,
                                       coap_oscore_find_handler_t           find_handler,
                                       coap_oscore_update_seq_num_handler_t update_seq_num_handler) {
  if (context == NULL)
    return;

  coap_lock_lock(return);
  context->oscore_find_cb = find_handler;
  context->oscore_update_seq_num_cb = update_seq_num_handler;
  coap_lock_unlock();
}

static coap_oscore_rcp_conf_t *
coap_oscore_get_recipient_conf(coap_oscore_conf_t *oscore_conf,
                               const coap_bin_const_t *rid) {
  coap_oscore_rcp_conf_t *next = oscore_conf->recipient_chain;

  while (next) {
    if (coap_binary_equal(next->recipient_id, rid)) {
      return next;
    }
    next = next->next_recipient;
  }
  return NULL;
}


COAP_API int
coap_oscore_recipient_set_latest_seq(coap_oscore_conf_t *oscore_conf,
                                     const coap_bin_const_t *recipient_id,
                                     uint64_t last_seq, uint64_t seq_window) {
  int ret;

  coap_lock_lock(return 0);
  ret = coap_oscore_recipient_set_latest_seq_lkd(oscore_conf, recipient_id, last_seq,
                                                 seq_window);
  coap_lock_unlock();
  return ret;
}

int
coap_oscore_recipient_set_latest_seq_lkd(coap_oscore_conf_t *oscore_conf,
                                         const coap_bin_const_t *recipient_id,
                                         uint64_t last_seq, uint64_t seq_window) {
  coap_oscore_rcp_conf_t *rcp_conf;

  rcp_conf = coap_oscore_get_recipient_conf(oscore_conf, recipient_id);
  if (rcp_conf) {
    rcp_conf->last_seq = last_seq;
    rcp_conf->sliding_window = seq_window;
    if (last_seq > 0) {
      rcp_conf->window_initialized = 1;
    }
    return 1;
  }
  return 0;
}

int
coap_pdu_get_oscore_ids(const coap_pdu_t *pdu,
                        const coap_bin_const_t **kid,
                        const coap_bin_const_t **kid_context) {
  if (kid)
    *kid = pdu ? pdu->oscore_kid : NULL;
  if (kid_context)
    *kid_context = pdu ? pdu->oscore_kid_context : NULL;
  return pdu && pdu->oscore_kid ? 1 : 0;
}

/** @} */

#else /* !COAP_OSCORE_SUPPORT */
int
coap_oscore_is_supported(void) {
  return 0;
}

int
coap_oscore_group_is_supported(void) {
  return 0;
}

int
coap_oscore_pairwise_is_supported(void) {
  return 0;
}

coap_session_t *
coap_new_client_session_oscore(coap_context_t *ctx,
                               const coap_address_t *local_if,
                               const coap_address_t *server,
                               coap_proto_t proto,
                               coap_oscore_conf_t *oscore_conf) {
  (void)ctx;
  (void)local_if;
  (void)server;
  (void)proto;
  (void)oscore_conf;
  return NULL;
}

coap_session_t *
coap_new_client_session_oscore3(coap_context_t *ctx,
                                const coap_address_t *local_if,
                                const coap_address_t *server,
                                coap_proto_t proto,
                                coap_oscore_conf_t *oscore_conf,
                                void *app_data,
                                coap_app_data_free_callback_t callback,
                                coap_str_const_t *ws_host) {
  (void)ctx;
  (void)local_if;
  (void)server;
  (void)proto;
  (void)oscore_conf;
  (void)app_data;
  (void)callback;
  (void)ws_host;
  return NULL;
}

coap_session_t *
coap_new_client_session_oscore_psk(coap_context_t *ctx,
                                   const coap_address_t *local_if,
                                   const coap_address_t *server,
                                   coap_proto_t proto,
                                   coap_dtls_cpsk_t *psk_data,
                                   coap_oscore_conf_t *oscore_conf) {
  (void)ctx;
  (void)local_if;
  (void)server;
  (void)proto;
  (void)psk_data;
  (void)oscore_conf;
  return NULL;
}

coap_session_t *
coap_new_client_session_oscore_psk3(coap_context_t *ctx,
                                    const coap_address_t *local_if,
                                    const coap_address_t *server,
                                    coap_proto_t proto,
                                    coap_dtls_cpsk_t *psk_data,
                                    coap_oscore_conf_t *oscore_conf,
                                    void *app_data,
                                    coap_app_data_free_callback_t callback,
                                    coap_str_const_t *ws_host) {
  (void)ctx;
  (void)local_if;
  (void)server;
  (void)proto;
  (void)psk_data;
  (void)oscore_conf;
  (void)app_data;
  (void)callback;
  (void)ws_host;
  return NULL;
}

coap_session_t *
coap_new_client_session_oscore_pki(coap_context_t *ctx,
                                   const coap_address_t *local_if,
                                   const coap_address_t *server,
                                   coap_proto_t proto,
                                   coap_dtls_pki_t *pki_data,
                                   coap_oscore_conf_t *oscore_conf) {
  (void)ctx;
  (void)local_if;
  (void)server;
  (void)proto;
  (void)pki_data;
  (void)oscore_conf;
  return NULL;
}

coap_session_t *
coap_new_client_session_oscore_pki3(coap_context_t *ctx,
                                    const coap_address_t *local_if,
                                    const coap_address_t *server,
                                    coap_proto_t proto,
                                    coap_dtls_pki_t *pki_data,
                                    coap_oscore_conf_t *oscore_conf,
                                    void *app_data,
                                    coap_app_data_free_callback_t callback,
                                    coap_str_const_t *ws_host) {
  (void)ctx;
  (void)local_if;
  (void)server;
  (void)proto;
  (void)pki_data;
  (void)oscore_conf;
  (void)app_data;
  (void)callback;
  (void)ws_host;
  return NULL;
}

int
coap_context_oscore_server(coap_context_t *context,
                           coap_oscore_conf_t *oscore_conf) {
  (void)context;
  (void)oscore_conf;
  return 0;
}

coap_oscore_conf_t *
coap_new_oscore_conf(coap_str_const_t conf_mem,
                     coap_oscore_save_seq_num_t save_seq_num_func,
                     void *save_seq_num_func_param,
                     uint64_t start_seq_num) {
  (void)conf_mem;
  (void)save_seq_num_func;
  (void)save_seq_num_func_param;
  (void)start_seq_num;
  return NULL;
}

int
coap_delete_oscore_conf(coap_oscore_conf_t *oscore_conf) {
  (void)oscore_conf;
  return 0;
}

int
coap_new_oscore_recipient(coap_context_t *context,
                          coap_bin_const_t *recipient_id) {
  (void)context;
  (void)recipient_id;
  return 0;
}

int
coap_delete_oscore_recipient(coap_context_t *context,
                             coap_bin_const_t *recipient_id) {
  (void)context;
  (void)recipient_id;
  return 0;
}

void
coap_oscore_register_external_handlers(coap_context_t                       *context,
                                       coap_oscore_find_handler_t           find_handler,
                                       coap_oscore_update_seq_num_handler_t update_seq_num_handler) {
  (void)context;
  (void)find_handler;
  (void)update_seq_num_handler;
}

COAP_API int
coap_oscore_recipient_set_latest_seq(coap_oscore_conf_t *oscore_conf,
                                     const coap_bin_const_t *recipient_id,
                                     uint64_t last_seq, uint64_t seq_window) {
  (void)oscore_conf;
  (void)recipient_id;
  (void)last_seq;
  (void)seq_window;
  return 0;
}

int
coap_pdu_get_oscore_ids(const coap_pdu_t *pdu,
                        const coap_bin_const_t **kid,
                        const coap_bin_const_t **kid_context) {
  (void)pdu;
  if (kid)
    *kid = NULL;
  if (kid_context)
    *kid_context = NULL;
  return 0;
}

#endif /* !COAP_OSCORE_SUPPORT */
