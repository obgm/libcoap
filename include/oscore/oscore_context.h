/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */

/*
 * Copyright (c) 2018, SICS, RISE AB
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the Institute nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE INSTITUTE AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE INSTITUTE OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/**
 * @file oscore_context.h
 * @brief An implementation of the Object Security for Constrained RESTful
 * Environments (RFC 8613).
 *
 * \author
 *      Martin Gunnarsson  <martin.gunnarsson@ri.se>
 * adapted to libcoap; added group communication
 *     Peter van der Stok <consultancy@vanderstok.org>
 *     on request of Fairhair alliance
 * adapted for libcoap integration
 *      Jon Shallow <supjps-libcoap@jpshallow.com>
 *
 */

#ifndef _OSCORE_CONTEXT_H
#define _OSCORE_CONTEXT_H

#include "coap3/coap_uthash_internal.h"
#include "oscore/oscore_cose.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @ingroup internal_api
 * @addtogroup oscore_internal
 * @{
 */

#define TOKEN_SEQ_NUM           2  /* to be set by application */
#define EP_CTX_NUM              10 /* to be set by application */
#define CONTEXT_SEQ_LEN         sizeof(uint64_t)

#define ED25519_PRIVATE_KEY_LEN 32
#define ED25519_PUBLIC_KEY_LEN  32
#define ED25519_SEED_LEN        32
#define ED25519_SIGNATURE_LEN   64

#define OSCORE_SEQ_MAX (((uint64_t)1 << 40) - 1)

typedef enum {
  OSCORE_MODE_SINGLE = 0, /**< Vanilla RFC 8613 support */
  OSCORE_MODE_GROUP,      /**< RFC 10021 support */
  OSCORE_MODE_PAIRWISE    /**< RFC 10021  support*/
} oscore_mode_t;

typedef struct oscore_sender_ctx_t oscore_sender_ctx_t;
typedef struct oscore_recipient_ctx_t oscore_recipient_ctx_t;
typedef struct oscore_association_t oscore_association_t;

#if COAP_OSCORE_GROUP_SUPPORT
typedef enum {
  OSCORE_AUTH_CRED_UNKNOWN = 0,
  OSCORE_AUTH_CRED_CWT,
  OSCORE_AUTH_CRED_CCS,
  OSCORE_AUTH_CRED_X509,
  OSCORE_AUTH_CRED_C509
} oscore_auth_cred_t;
#endif /* COAP_OSCORE_GROUP_SUPPORT */

struct oscore_ctx_t {
  struct oscore_ctx_t *next;
  /* RFC8613 3.1 */
  cose_alg_t aead_alg;             /**< Set to one of COSE_ALGORITHM_AES* */
  cose_hkdf_alg_t hkdf_alg;        /**< Set to one of COSE_HKDF_ALG_* */
  coap_bin_const_t *master_secret;
  coap_bin_const_t *master_salt;
  coap_bin_const_t *id_context; /**< contains GID in case of group */
  coap_bin_const_t *common_iv;  /**< Derived from Master Secret,
                                     Master Salt, and ID Context */
  oscore_sender_ctx_t *sender_context;
  oscore_recipient_ctx_t *recipient_chain;
  /* RFC8613 B.1.2 */
  uint8_t rfc8613_b_1_2; /**< 1 if rfc8613 B.1.2 enabled else 0 */
  /* RFC8613 B.2 */
  uint8_t rfc8613_b_2;   /**< 1 if rfc8613 B.2 protocol else 0 */
  uint8_t b_2_derived;   /**< 1 if set up by rfc8613 B.2 protocol else 0 */
  uint32_t replay_window_size;
  /* Tracking */
  uint32_t ssn_freq;     /**< Sender Seq Num update frequency */
  coap_oscore_save_seq_num_t save_seq_num_func; /**< Called every seq num
                                                     change */
  void *save_seq_num_func_param; /**< Passed to save_seq_num_func() */
#if COAP_OSCORE_GROUP_SUPPORT
  /* RFCxxxx 2. */
  oscore_auth_cred_t auth_cred_fmt; /**< Authentication credentials format */
  coap_crypto_cred_t *gm_cred; /**< Group Manager Credentials */
  cose_alg_t alg_group_enc;       /**< Group Encryption Algorithm */
  cose_alg_t alg_signature;       /**< Group Signature Algorithm */
  coap_bin_const_t *sign_enc_key; /**< Group Signature Encryption Key */
  cose_alg_t alg_pairwise_key_agreement; /**< Pairwise Agreement Algorithm */
  coap_bin_const_t *sign_params; /**< binary CBOR array */
#endif /* COAP_OSCORE_GROUP_SUPPORT */
};

typedef struct oscore_pw_chain_t {
  struct oscore_pw_chain_t *next;
  coap_bin_const_t *pw_sender_key;
} oscore_pw_chain_t;

struct oscore_sender_ctx_t {
  /* RFC8613 3.1 */
  coap_bin_const_t *sender_id;
  coap_bin_const_t *sender_key;
  uint64_t seq;            /**< Sender Sequence Number */
  /* Tracking */
  uint64_t next_seq; /**< Used for ssn_freq updating */
#if COAP_OSCORE_GROUP_SUPPORT
  /* RFCxxxx 2. */
  int group_mode;          /**< 1 if group mode being used else 0 */
  int pairwise_mode;       /**< 1 if pairwise mode being used else 0 */
  coap_crypto_pri_key_t *my_private_key;
  coap_crypto_cred_t *sender_cred;
  oscore_pw_chain_t *pw_sender_key_chain;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
};

struct oscore_recipient_ctx_t {
  unsigned ref;   /**< Reference counter to keep track of linked associations
                      / active sessions */
  oscore_recipient_ctx_t *next_recipient; /**< This field allows recipient chaining */
  oscore_ctx_t *osc_ctx;
  /* RFC8613 3.1 */
  coap_bin_const_t *recipient_id;
  coap_bin_const_t *recipient_key;
  uint64_t last_seq;
  /*  uint64_t highest_seq; */
  uint64_t sliding_window;
  uint64_t rollback_sliding_window;
  uint64_t rollback_last_seq;
  uint8_t echo_value[8];
  uint8_t initial_state;
  uint8_t rollback_initial_state;
  uint8_t rollback_valid;
  uint8_t silent_server;
  oscore_mode_t mode;
#if COAP_OSCORE_GROUP_SUPPORT
  /* RFCxxxx 2. */
  coap_crypto_cred_t *rem_cred;
  coap_bin_const_t *pw_rem_recipient_key;
#endif /* COAP_OSCORE_GROUP_SUPPORT */
};

#define OSCORE_ASSOCIATIONS_ADD(r, obj)                                        \
  HASH_ADD(hh, (r), token->s[0], (obj)->token->length, (obj))

#define OSCORE_ASSOCIATIONS_DELETE(r, obj) HASH_DELETE(hh, (r), (obj))

#define OSCORE_ASSOCIATIONS_ITER(r, tmp)                                       \
  oscore_associations_t *tmp, *rtmp;                                           \
  HASH_ITER (hh, (r), tmp, rtmp)

#define OSCORE_ASSOCIATIONS_ITER_SAFE(e, el, rtmp)                             \
  for ((el) = (e); (el) && ((rtmp) = (el)->hh.next, 1); (el) = (rtmp))

#define OSCORE_ASSOCIATIONS_FIND(r, k, res)                                    \
  { HASH_FIND(hh, (r), (k)->s, (k)->length, (res)); }

struct oscore_association_t {
  UT_hash_handle hh;
  oscore_recipient_ctx_t *recipient_ctx;
  coap_pdu_t *sent_pdu;
  coap_bin_const_t *token;
  coap_bin_const_t *aad;
  coap_bin_const_t *nonce;
  coap_bin_const_t *partial_iv;
  coap_bin_const_t *obs_partial_iv;
  coap_tick_t last_seen;
  uint8_t is_observe;
  uint8_t just_set_up;
};

/**
 * oscore_derive_ctx - derive a osc_ctx from oscore_conf information
 *
 * @param c_context The CoAP context to associate OSCORE context with.
 * @param oscore_conf The OSCORE configuration to use.
 *
 * @return NULL if failure or derived OSCORE context linked onto
 *         @p c_context chain.
 */
oscore_ctx_t *oscore_derive_ctx(coap_context_t *c_context,
                                coap_oscore_conf_t *oscore_conf);

/**
 * oscore_derive_ctx_from_conf - derive a osc_ctx from oscore_conf information
 *
 * @param oscore_conf The OSCORE configuration to use.
 *
 * @return NULL if failure or derived OSCORE context.
 */
oscore_ctx_t *oscore_derive_ctx_from_conf(coap_oscore_conf_t *oscore_conf);

/**
 * oscore_duplicate_ctx - duplicate a osc_ctx
 *
 * @param c_context The CoAP context to associate OSCORE context with.
 * @param o_osc_ctx The OSCORE context to duplicate.
 * @param sender_id The Sender ID to use in the duplication.
 * @param recipient_id The Recipient ID to use in the duplication.
 * @param id_context The Context ID to use in the duplicate.
 *
 * @return NULL if failure or duplicated OSCORE context linked onto
 *         @p c_context chain.
 */
oscore_ctx_t *oscore_duplicate_ctx(coap_context_t *c_context,
                                   oscore_ctx_t *o_osc_ctx,
                                   coap_bin_const_t *sender_id,
                                   coap_bin_const_t *recipient_id,
                                   coap_bin_const_t *id_context);

/**
 * oscore_update_ctx - update a osc_ctx with a new id_context
 *
 * @param osc_ctx The OSCORE context to update.
 * @param id_context The Context ID to use in the duplicate.
 */
void oscore_update_ctx(oscore_ctx_t *osc_ctx, coap_bin_const_t *id_context);

void oscore_free_context(oscore_ctx_t *osc_ctx);

void oscore_free_contexts(coap_context_t *c_context);

int oscore_remove_context(coap_context_t *c_context, oscore_ctx_t *osc_ctx);

int oscore_add_context(coap_context_t *c_context, oscore_ctx_t *osc_ctx);

/**
 * Check if oscore context is attached to a the provided context.
 *
 * @param osc_ctx The OSCORE context to check for being attached.
 * @return @c 1 if @p osc_ctx is not attached to any context, @c 0 otherwise.
 */
int oscore_is_context_attached(const oscore_ctx_t *osc_ctx);

/**
 * oscore_add_recipient - add in recipient information
 *
 * @param ctx The OSCORE context to add to.
 * @param rcp_conf The recipient configuration information (deleted on return
 *                 of function).
 * @param break_key @c 1 if testing for broken keys, else @c 0.
 *
 * @return NULL if failure or recipient context linked onto @p ctx chain.
 */
oscore_recipient_ctx_t *oscore_add_recipient(oscore_ctx_t *ctx,
                                             coap_oscore_rcp_conf_t *rcp_conf,
                                             uint32_t break_key);

int oscore_delete_recipient(oscore_ctx_t *osc_ctx, coap_bin_const_t *rid);

void oscore_free_sender(oscore_sender_ctx_t *snd_ctx);

/**
 * Cleanup recipient context, including releasing the oscore context if the
 * oscore context referenced is not attached to the coap_context_t.
 *
 * @param recipient_ctx The recipient context to cleanup. Will set the pointer
 *                      to NULL after cleanup.
 */
void oscore_release_recipient_ctx(oscore_recipient_ctx_t **recipient_ctx);

/**
 * Increment the recipient context reference count.
 *
 * @param recipient_ctx The recipient context to increment the reference count.
 */
void oscore_reference_recipient_ctx(oscore_recipient_ctx_t *recipient_ctx);

uint8_t oscore_bytes_equal(uint8_t *a_ptr,
                           uint8_t a_len,
                           uint8_t *b_ptr,
                           uint8_t b_len);

void oscore_convert_to_hex(const uint8_t *src,
                           size_t src_len,
                           char *dest,
                           size_t dst_len);

void oscore_log_hex_value(coap_log_t level,
                          const char *name,
                          coap_bin_const_t *value);

void oscore_log_int_value(coap_log_t level, const char *name, int value);

void oscore_log_char_value(coap_log_t level, const char *name,
                           const char *value);

/**
 * Locate an OSCORE security context in libcoap's in-RAM registry only.
 *
 * Walks @p c_context->p_osc_ctx and matches @p rcpkey_id and optionally
 * @p ctxkey_id or Appendix B.2 @p oscore_r2. Does not use
 * @p c_context->oscore_find_cb and does not require a CoAP session.
 *
 * @param c_context The CoAP context whose attached OSCORE contexts are searched.
 * @param rcpkey_id The Recipient Key ID (KID); may be zero length.
 * @param ctxkey_id ID Context to match, or @c NULL to skip ID Context check.
 * @param oscore_r2 First 8 bytes of ID Context for B.2 matching, or @c NULL.
 * @param recipient_ctx Updated with the matching recipient, or @c NULL.
 *
 * @return The OSCORE context, or @c NULL if not found in RAM.
 */
oscore_ctx_t *oscore_find_context_in_ram(const coap_context_t *c_context,
                                         const coap_bin_const_t rcpkey_id,
                                         const coap_bin_const_t *ctxkey_id,
                                         uint8_t *oscore_r2,
                                         oscore_recipient_ctx_t **recipient_ctx);

/**
 *  oscore_find_context - Locate recipient context (and hence OSCORE context)
 *
 * @param session The CoAP session to search.
 * @param rcpkey_id The Recipient kid (can be 0 length).
 * @param ctxkey_id The ID Context to match (or NULL if no check).
 * @param oscore_r2 Partial id_context to match against or NULL.
 * @param recipient_ctx Updated with the found recipient context.
 *
 * return The OSCORE context and @p recipient_ctx updated, or NULL is error.
 */
oscore_ctx_t *oscore_find_context(coap_session_t *session,
                                  const coap_bin_const_t rcpkey_id,
                                  const coap_bin_const_t *ctxkey_id,
                                  uint8_t *oscore_r2,
                                  oscore_recipient_ctx_t **recipient_ctx);

void oscore_enter_context(coap_context_t *c_context, oscore_ctx_t *osc_ctx);

void oscore_free_association(oscore_association_t *association);

int oscore_new_association(coap_session_t *session,
                           coap_pdu_t *sent_pdu,
                           coap_bin_const_t *token,
                           oscore_recipient_ctx_t *recipient_ctx,
                           coap_bin_const_t *aad,
                           coap_bin_const_t *nonce,
                           coap_bin_const_t *partial_iv,
                           int is_observe);

oscore_association_t *oscore_find_association(coap_session_t *session,
                                              coap_bin_const_t *token);

int oscore_delete_association(coap_session_t *session,
                              oscore_association_t *association);

void oscore_delete_server_associations(coap_session_t *session);

int oscore_derive_keystream(oscore_ctx_t *osc_ctx,
                            cose_encrypt0_t *code,
                            uint8_t coap_request,
                            coap_bin_const_t *sender_key,
                            coap_bin_const_t *id_context,
                            size_t cs_size,
                            uint8_t *keystream,
                            size_t keystream_size);

coap_bin_const_t *oscore_build_key(oscore_ctx_t *osc_ctx,
                                   coap_bin_const_t *salt,
                                   coap_bin_const_t *ikm,
                                   cose_alg_t aead_alg,
                                   coap_bin_const_t *id,
                                   coap_str_const_t *type,
                                   size_t out_len);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* _OSCORE_CONTEXT_H */
