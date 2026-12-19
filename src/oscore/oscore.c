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
 * @file oscore.c
 * @brief An implementation of the Object Security for Constrained RESTful
 * Environments (RFC 8613).
 *
 * \author Martin Gunnarsson  <martin.gunnarsson@ri.se>
 * adapted to libcoap and major rewrite
 *     Peter van der Stok <consultancy@vanderstok.org>
 *     on request of Fairhair alliance
 * adapted for libcoap integration
 *      Jon Shallow <supjps-libcoap@jpshallow.com>
 *
 */

#include "coap3/coap_libcoap_build.h"

#if COAP_OSCORE_SUPPORT

/* oscore_cs_params
 * returns cbor array [[param_type], [paramtype, param]]
 */
uint8_t *
oscore_cs_params(int8_t param, int8_t param_type, size_t *len) {
  uint8_t buf[50];
  size_t rem_size = sizeof(buf);
  uint8_t *pt = buf;
  uint8_t *result;

  *len = 0;
  if (!oscore_cbor_put_array(&pt, &rem_size, 2, len) ||
      !oscore_cbor_put_array(&pt, &rem_size, 1, len) ||
      !oscore_cbor_put_number(&pt, &rem_size, param_type, len) ||
      !oscore_cbor_put_array(&pt, &rem_size, 2, len) ||
      !oscore_cbor_put_number(&pt, &rem_size, param_type, len) ||
      !oscore_cbor_put_number(&pt, &rem_size, param, len))
    goto fail;
  result = coap_malloc_type(COAP_STRING, *len);
  if (result == NULL)
    goto fail;
  memcpy(result, buf, *len);
  return result;
fail:
  *len = 0;
  return NULL;
}

/* oscore_cs_key_params
 * returns cbor array [paramtype, param]
 */
uint8_t *
oscore_cs_key_params(cose_curve_t param, int8_t param_type, size_t *len) {
  uint8_t buf[50];
  size_t rem_size = sizeof(buf);
  uint8_t *pt = buf;
  uint8_t *result;

  *len = 0;
  if (!oscore_cbor_put_array(&pt, &rem_size, 2, len) ||
      !oscore_cbor_put_number(&pt, &rem_size, param_type, len) ||
      !oscore_cbor_put_number(&pt, &rem_size, param, len))
    goto fail;
  result = coap_malloc_type(COAP_STRING, *len);
  if (result == NULL)
    goto fail;
  memcpy(result, buf, *len);
  return result;
fail:
  *len = 0;
  return NULL;
}

#if COAP_OSCORE_GROUP_SUPPORT
/* extract_param
 * extract algorithm parameter from [type, param]
 */
static int
extract_param(const uint8_t **oscore_cbor_array, size_t *array_len) {
  int64_t mm = 0;
  uint8_t elem = oscore_cbor_get_next_element(oscore_cbor_array, array_len);
  if (elem == CBOR_ARRAY) {
    uint64_t arr_size = 0;
    if (oscore_cbor_get_element_size_checked(oscore_cbor_array, array_len,
                                             &arr_size) != 0 ||
        arr_size != 2)
      return 0;
    for (uint16_t i = 0; i < arr_size; i++) {
      uint8_t ok = oscore_cbor_get_number(oscore_cbor_array, array_len, &mm);
      if (ok != 0)
        return 0;
    }
    return (int)mm;
  }
  return 0;
}

/* extract_type
 * extract algorithm parameter from [type, param]
 */
static int
extract_type(const uint8_t **oscore_cbor_array, size_t *array_len) {
  int64_t mm = 0;
  uint8_t elem = oscore_cbor_get_next_element(oscore_cbor_array, array_len);
  if (elem == CBOR_ARRAY) {
    uint64_t arr_size = 0;
    if (oscore_cbor_get_element_size_checked(oscore_cbor_array, array_len,
                                             &arr_size) != 0 ||
        arr_size != 2)
      return 0;
    if (oscore_cbor_get_number(oscore_cbor_array, array_len, &mm) != 0)
      return 0;
    return (int)mm;
  }
  return 0;
}

static int
put_cred(uint8_t **buffer, size_t *rem, const coap_crypto_cred_t *cred, size_t *used) {
  const coap_bin_const_t *bytes;

  if (!cred)
    return 0;
  bytes = cred->cred_type == OSCORE_AUTH_CRED_CCS ? cred->auth_cred : cred->pub_der;
  return bytes && oscore_cbor_put_bytes(buffer, rem, bytes->s, bytes->length, used);
}
#endif /* COAP_OSCORE_GROUP_SUPPORT */

/*
 * Build the CBOR for external_aad
 *
 * external_aad = bstr .cbor aad_array
 *
 * No group mode
 * aad_array = [
 *   oscore_version : uint,
 *   algorithms : [ aead_alg : int / tstr ],
 *   request_kid : bstr,
 *   request_piv : bstr,
 *   options : bstr,
 * ]
 *
 * Group mode
 * aad_array = [
 *   oscore_version : uint,
 *   algorithms : [aead_alg : int / tstr / null,
 *                 alg_group_enc : int / tstr / null,
 *                 alg_signature : int / tstr / null,
 *                 alg_pairwise_key_agreement : int / tstr / null],
 *   request_kid : bstr,
 *   request_piv : bstr,
 *   options : bstr,
 *   request_kid_context : bstr,
 *   OSCORE_option: bstr,
 *   sender_cred: bstr,        (initiator's key)
 *   gm_cred: bstr / null
 * ]
 */
size_t
oscore_prepare_e_aad(oscore_ctx_t *ctx,
                     cose_encrypt0_t *cose,
                     const uint8_t *oscore_option,
                     size_t oscore_option_len,
                     coap_crypto_cred_t *sender_cred,
#if COAP_OSCORE_GROUP_SUPPORT
                     oscore_mode_t mode,
#endif /* COAP_OSCORE_GROUP_SUPPORT */
                     uint8_t *external_aad_ptr,
                     size_t external_aad_size) {
  uint8_t *p = external_aad_ptr;
  size_t rem = external_aad_size;
  size_t len = 0;
  size_t elements = 5;

#if COAP_OSCORE_GROUP_SUPPORT
  if (mode != OSCORE_MODE_SINGLE)
    elements = 9;
#else /* ! COAP_OSCORE_GROUP_SUPPORT */
  (void)oscore_option;
  (void)oscore_option_len;
  (void)sender_cred;
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  /* Array header and OSCORE version */
  if (!oscore_cbor_put_array(&p, &rem, elements, &len) ||
      !oscore_cbor_put_unsigned(&p, &rem, 1, &len))
    goto fail;

#if COAP_OSCORE_GROUP_SUPPORT
  if (mode != OSCORE_MODE_SINGLE) {
    /* RFC 10021 Section 3.4 uses null only for unset algorithms. */
    const cose_alg_t algs[] = {
      ctx->aead_alg, ctx->alg_group_enc, ctx->alg_signature, ctx->alg_pairwise_key_agreement
    };
    const size_t count = sizeof(algs) / sizeof(algs[0]);

    if (!oscore_cbor_put_array(&p, &rem, count, &len))
      goto fail;
    for (size_t i = 0; i < count; i++) {
      if (algs[i]) {
        if (!oscore_cbor_put_number(&p, &rem, algs[i], &len))
          goto fail;
      } else if (!oscore_cbor_put_nil(&p, &rem, &len)) {
        goto fail;
      }
    }
  } else
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  {
    if (!oscore_cbor_put_array(&p, &rem, 1, &len) ||
        !oscore_cbor_put_number(&p, &rem, ctx->aead_alg, &len))
      goto fail;
  }

  /* Request KID, partial IV and the currently empty protected options */
  if (!oscore_cbor_put_bytes(&p, &rem, cose->key_id.s, cose->key_id.length, &len) ||
      !oscore_cbor_put_bytes(&p, &rem, cose->partial_iv.s, cose->partial_iv.length, &len) ||
      !oscore_cbor_put_bytes(&p, &rem, NULL, 0, &len))
    goto fail;

#if COAP_OSCORE_GROUP_SUPPORT
  if (mode != OSCORE_MODE_SINGLE) {
    const coap_bin_const_t *id = ctx->id_context;

    if (!oscore_cbor_put_bytes(&p, &rem, id ? id->s : NULL, id ? id->length : 0, &len) ||
        !oscore_cbor_put_bytes(&p, &rem, oscore_option, oscore_option_len, &len) ||
        !put_cred(&p, &rem, sender_cred, &len))
      goto fail;
    if (ctx->gm_cred) {
      if (!put_cred(&p, &rem, ctx->gm_cred, &len))
        goto fail;
    } else if (!oscore_cbor_put_nil(&p, &rem, &len)) {
      goto fail;
    }
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  return len;

fail:
  coap_log_info("oscore_prepare_e_aad: Cannot encode external AAD in %" PRIuS " bytes\n",
                external_aad_size);
  return 0;
}

/*
 * oscore_encode_option_value
 */
ssize_t
oscore_encode_option_value(uint8_t *option_buffer,
                           size_t option_buf_len,
                           cose_encrypt0_t *cose,
                           uint8_t group_flag,
                           uint8_t appendix_b_2) {
  size_t offset;
  size_t rem_space;

#if ! COAP_OSCORE_GROUP_SUPPORT
  (void)group_flag;
#endif /* ! COAP_OSCORE_GROUP_SUPPORT */
  if (cose->partial_iv.length > 5 || option_buf_len == 0) {
    return -1;
  }
  if (option_buf_len > 255)
    option_buf_len = 255;
#if COAP_OSCORE_GROUP_SUPPORT
  if (group_flag == 1) {
    option_buffer[0] = 0x20;
    cose->group_flag = 1;
  } else
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    option_buffer[0] = 0;
  offset = 1;
  rem_space = option_buf_len - 1;

  if (cose->partial_iv.length > 0 && cose->partial_iv.length <= 5 &&
      cose->partial_iv.s != NULL) {
    if (rem_space < cose->partial_iv.length)
      return -1;
    option_buffer[0] |= (0x07 & cose->partial_iv.length);
    memcpy(&(option_buffer[offset]),
           cose->partial_iv.s,
           cose->partial_iv.length);
    offset += cose->partial_iv.length;
    rem_space -= cose->partial_iv.length;
  }

  if (cose->kid_context.length > 0 && cose->kid_context.s != NULL) {
    if (appendix_b_2) {
      /* Need to CBOR wrap kid_context - yuk! */
      uint8_t *ptr;
      size_t wrap_len = 0;

      if (rem_space < 1)
        return -1;
      /* The length byte goes into option_buffer[offset] and the wrapped
         kid_context starts at option_buffer[offset+1], so take the length
         byte off rem_space before it is passed on as the space left at ptr. */
      rem_space -= 1;
      ptr = &option_buffer[offset+1];
      if (!oscore_cbor_put_bytes(&ptr, &rem_space, cose->kid_context.s,
                                 cose->kid_context.length, &wrap_len))
        return -1;
      option_buffer[0] |= 0x10;
      option_buffer[offset] = (uint8_t)wrap_len;
      offset += wrap_len + 1;
    } else {
      if (rem_space < 1 + cose->kid_context.length)
        return -1;
      option_buffer[0] |= 0x10;
      option_buffer[offset] = (uint8_t)cose->kid_context.length;
      offset++;
      rem_space--;
      memcpy(&(option_buffer[offset]),
             cose->kid_context.s,
             (uint8_t)cose->kid_context.length);
      offset += cose->kid_context.length;
      rem_space -= cose->kid_context.length;
    }
  }

  if (cose->key_id.s != NULL) {
    option_buffer[0] |= 0x08;
    if (rem_space < cose->key_id.length)
      return -1;
    if (cose->key_id.length) {
      memcpy(&(option_buffer[offset]), cose->key_id.s, cose->key_id.length);
      offset += cose->key_id.length;
      rem_space -= cose->key_id.length;
    }
  }

  if (offset == 1 && option_buffer[0] == 0) {
    /* If option_value is 0x00 it should be empty. */
    offset = 0;
  }
  cose->oscore_option.s = option_buffer;
  cose->oscore_option.length = offset;
  return offset;
}

/*
 * oscore_decode_option_value
 * error: return 0
 * OK: return 1
 *
 * Basic assumption is that all is preset to 0 or NULL on entry
 */
int
oscore_decode_option_value(const uint8_t *opt_value,
                           size_t option_len,
                           cose_encrypt0_t *cose) {
  uint8_t partial_iv_len;
  size_t offset = 1;

  cose->oscore_option.s = opt_value;
  cose->oscore_option.length = option_len;

  if (option_len == 0)
    return 1; /* empty option */

  partial_iv_len = (opt_value[0] & 0x07);
  if (option_len > 255 || partial_iv_len == 6 || partial_iv_len == 7 ||
      (opt_value[0] & 0xC0) != 0) {
    return 0;
  }

  if ((opt_value[0] & 0x20) != 0) {
#if COAP_OSCORE_GROUP_SUPPORT
    cose->group_flag = 1;
  } else {
    cose->group_flag = 0;
#else  /* ! COAP_OSCORE_GROUP_SUPPORT */
    return 0;
#endif /* ! COAP_OSCORE_GROUP_SUPPORT */
  }

  if (partial_iv_len != 0) {
    coap_bin_const_t partial_iv;
    if (offset + partial_iv_len > option_len) {
      return 0;
    }
    partial_iv.s = &(opt_value[offset]);
    partial_iv.length = partial_iv_len;
    cose_encrypt0_set_partial_iv(cose, &partial_iv);
    offset += partial_iv_len;
  }

  if ((opt_value[0] & 0x10) != 0) {
    coap_bin_const_t kid_context;

    if (offset >= option_len)
      return 0;
    kid_context.length = opt_value[offset];
    offset++;
    if (offset + kid_context.length > option_len) {
      return 0;
    }
    kid_context.s = &(opt_value[offset]);
    cose_encrypt0_set_kid_context(cose, &kid_context);
    offset = offset + kid_context.length;
  }

  if ((opt_value[0] & 0x08) != 0) {
    coap_bin_const_t key_id;

    key_id.length = option_len - offset;
    if ((int)key_id.length < 0) {
      return 0;
    }
    key_id.s = &(opt_value[offset]);
    cose_encrypt0_set_key_id(cose, &key_id);
  } else if (offset != option_len) {
    /* Without the kid flag, nothing may follow the partial IV and kid context */
    return 0;
  }
  return 1;
}

#if COAP_OSCORE_GROUP_SUPPORT
/* Sets alg and keys in COSE SIGN  */
void
oscore_populate_sign(cose_sign1_t *sign,
                     oscore_ctx_t *ctx,
                     coap_crypto_cred_t *cred,
                     coap_crypto_pri_key_t *private_key) {
  coap_bin_const_t sign_param = *ctx->sign_params;
  coap_bin_const_t sign_type = *ctx->sign_params;

  cose_sign1_set_alg(sign,
                     ctx->alg_signature,
                     extract_param(&sign_param.s, &sign_param.length),
                     extract_type(&sign_type.s, &sign_type.length));

  if (private_key)
    cose_sign1_set_private_key(sign, private_key);

  cose_sign1_set_public_cred(sign, cred);
}

/*
 * oscore_prepare_sig_structure
 *
 * creates and sets structure to be signed
 */
size_t
oscore_prepare_sig_structure(uint8_t *sig_ptr,
                             size_t sig_size,
                             const uint8_t *e_aad_buffer,
                             size_t e_aad_len,
                             const uint8_t *text,
                             size_t text_len) {
  size_t sig_len = 0;
  size_t rem_size = sig_size;
  static const char countersig0[] = "CounterSignature0";

  /* Context, two empty protected headers, external AAD and payload */
  if (!oscore_cbor_put_array(&sig_ptr, &rem_size, 5, &sig_len) ||
      !oscore_cbor_put_text(&sig_ptr, &rem_size, countersig0, sizeof(countersig0) - 1, &sig_len) ||
      !oscore_cbor_put_bytes(&sig_ptr, &rem_size, NULL, 0, &sig_len) ||
      !oscore_cbor_put_bytes(&sig_ptr, &rem_size, NULL, 0, &sig_len) ||
      !oscore_cbor_put_bytes(&sig_ptr, &rem_size, e_aad_buffer, e_aad_len, &sig_len) ||
      !oscore_cbor_put_bytes(&sig_ptr, &rem_size, text, text_len, &sig_len))
    return 0;
  return sig_len;
}
#endif /* COAP_OSCORE_GROUP_SUPPORT */

/*
 * oscore_prepare_aad
 *
 * Creates and sets External AAD for encryption
 */
size_t
oscore_prepare_aad(const uint8_t *external_aad_buffer,
                   size_t external_aad_len,
                   uint8_t *aad_buffer,
                   size_t aad_size) {
  size_t len = 0;
  size_t rem_size = aad_size;
  static const char encrypt0[] = "Encrypt0";

  /* Context, empty protected header and external AAD */
  if (!oscore_cbor_put_array(&aad_buffer, &rem_size, 3, &len) ||
      !oscore_cbor_put_text(&aad_buffer, &rem_size, encrypt0, sizeof(encrypt0) - 1, &len) ||
      !oscore_cbor_put_bytes(&aad_buffer, &rem_size, NULL, 0, &len) ||
      !oscore_cbor_put_bytes(&aad_buffer, &rem_size, external_aad_buffer, external_aad_len, &len)) {
    coap_log_info("oscore_prepare_aad: Buffer size too small: %" PRIuS "\n", aad_size);
    return 0;
  }
  return len;
}

/*
 * oscore_generate_nonce
 *
 * Creates Nonce
 * See https://datatracker.ietf.org/doc/html/rfc8613#section-5.2 and Figure 8.
 */
void
oscore_generate_nonce(cose_encrypt0_t *ptr,
                      oscore_ctx_t *ctx,
                      uint8_t *buffer,
                      uint8_t size) {
  size_t tmp_len;

  memset(buffer, 0, size);
  /* ID_PIV */
  if (ptr->key_id.length > size - 6UL) {
    tmp_len = size - 6;
  } else {
    tmp_len = ptr->key_id.length;
  }
  if (ptr->key_id.s)
    memcpy(&(buffer[((size - 5) - tmp_len)]),
           ptr->key_id.s,
           tmp_len);
  /* S */
  buffer[0] = (uint8_t)tmp_len;
  /* PIV */
  if (ptr->partial_iv.length > size) {
    tmp_len = size;
  } else {
    tmp_len = ptr->partial_iv.length;
  }
  if (tmp_len > 5) {
    tmp_len = 5;
  }
  if (tmp_len) {
    memcpy(&(buffer[size - tmp_len]),
           ptr->partial_iv.s,
           tmp_len);
  }
  /* XOR */
  for (int i = 0; i < size; i++) {
    buffer[i] = buffer[i] ^ (uint8_t)ctx->common_iv->s[i];
  }
}

/*
 * oscore_validate_sender_seq
 *
 * Return 1 if OK, 0 otherwise
 */
uint8_t
oscore_validate_sender_seq(oscore_recipient_ctx_t *ctx, cose_encrypt0_t *cose) {
  uint64_t incoming_seq =
      coap_decode_var_bytes8(cose->partial_iv.s, cose->partial_iv.length);

  if (incoming_seq >= OSCORE_SEQ_MAX) {
    coap_log_warn("OSCORE Replay protection, SEQ larger than SEQ_MAX.\n");
    return 0;
  }

  ctx->rollback_last_seq = ctx->last_seq;
  ctx->rollback_sliding_window = ctx->sliding_window;
  ctx->rollback_initial_state = ctx->initial_state;
  ctx->rollback_valid = 1;

  /* Special case since we do not use unsigned int for seq */
  if (ctx->initial_state == 1) {
    ctx->initial_state = 0;
    /* bitfield. B0 biggest seq seen.  B1 seq-1 seen, B2 seq-2 seen etc. */
    ctx->sliding_window = 1;
    ctx->last_seq = incoming_seq;
  } else if (incoming_seq > ctx->last_seq) {
    /* Update the replay window */
    uint64_t shift = incoming_seq - ctx->last_seq;
    /* bitfield. B0 biggest seq seen.  B1 seq-1 seen, B2 seq-2 seen etc. */
    if (shift >= ctx->osc_ctx->replay_window_size || shift >= 64) {
      ctx->sliding_window = 0;
    } else {
      ctx->sliding_window <<= shift;
    }
    ctx->sliding_window |= 1;
    ctx->last_seq = incoming_seq;
  } else if (incoming_seq == ctx->last_seq) {
    coap_log_warn("OSCORE: Replay protection, replayed SEQ (%" PRIu64 ")\n",
                  incoming_seq);
    return 0;
  } else { /* incoming_seq < last_seq */
    uint64_t shift = ctx->last_seq - incoming_seq;
    uint64_t pattern;

    if (shift >= ctx->osc_ctx->replay_window_size || shift >= 64) {
      coap_log_warn(
          "OSCORE: Replay protection, SEQ outside of replay window (%" PRIu64
          " %" PRIu64 ")\n",
          ctx->last_seq, incoming_seq);
      return 0;
    }
    /* seq + replay_window_size > last_seq */
    pattern = 1ULL << shift;
    if (ctx->sliding_window & pattern) {
      coap_log_warn("OSCORE: Replay protection, replayed SEQ (%" PRIu64 ")\n",
                    incoming_seq);
      return 0;
    }
    /* bitfield. B0 biggest seq seen.  B1 seq-1 seen, B2 seq-2 seen etc. */
    ctx->sliding_window |= pattern;
  }
  coap_log_oscore("OSCORE: window 0x%" PRIx64 " seq-B0 %" PRIu64 " SEQ %"
                  PRIu64 "\n",
                  ctx->sliding_window,
                  ctx->last_seq,
                  incoming_seq);
  return 1;
}

/*
 * oscore_increment_sender_seq
 *
 * Return 0 if SEQ MAX, return 1 if OK
 */
uint8_t
oscore_increment_sender_seq(oscore_ctx_t *ctx) {
  ctx->sender_context->seq++;

  if (ctx->sender_context->seq >= OSCORE_SEQ_MAX) {
    return 0;
  } else {
    return 1;
  }
}

/*
 * oscore_roll_back_seq
 *
 * Restore the sequence number and replay-window to the previous state. This
 * is to be used when decryption fail.
 */
void
oscore_roll_back_seq(oscore_recipient_ctx_t *ctx) {

  if (ctx->rollback_valid) {
    ctx->sliding_window = ctx->rollback_sliding_window;
    ctx->last_seq = ctx->rollback_last_seq;
    ctx->initial_state = ctx->rollback_initial_state;
    ctx->rollback_valid = 0;
  }
}

#else /* ! COAP_OSCORE_SUPPORT */

#ifdef __clang__
/* Make compilers happy that do not like empty modules. As this function is
 * never used, we ignore -Wunused-function at the end of compiling this file
 */
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
static inline void
dummy(void) {
}

#endif /* ! COAP_OSCORE_SUPPORT */
