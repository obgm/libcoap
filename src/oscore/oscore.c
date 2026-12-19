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
  size_t nb;
  uint8_t *result;

  *len = 0;
  if ((nb = oscore_cbor_put_array(&pt, &rem_size, 2)) == 0)
    return NULL;
  *len += nb;
  if ((nb = oscore_cbor_put_array(&pt, &rem_size, 1)) == 0)
    goto fail;
  *len += nb;
  if ((nb = oscore_cbor_put_number(&pt, &rem_size, param_type)) == 0)
    goto fail;
  *len += nb;
  if ((nb = oscore_cbor_put_array(&pt, &rem_size, 2)) == 0)
    goto fail;
  *len += nb;
  if ((nb = oscore_cbor_put_number(&pt, &rem_size, param_type)) == 0)
    goto fail;
  *len += nb;
  if ((nb = oscore_cbor_put_number(&pt, &rem_size, param)) == 0)
    goto fail;
  *len += nb;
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
  size_t nb;
  uint8_t *result;

  *len = 0;
  if ((nb = oscore_cbor_put_array(&pt, &rem_size, 2)) == 0)
    return NULL;
  *len += nb;
  if ((nb = oscore_cbor_put_number(&pt, &rem_size, param_type)) == 0)
    goto fail;
  *len += nb;
  if ((nb = oscore_cbor_put_number(&pt, &rem_size, param)) == 0)
    goto fail;
  *len += nb;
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
  size_t external_aad_len = 0;
  size_t rem_size = external_aad_size;
  size_t len;

#if ! COAP_OSCORE_GROUP_SUPPORT
  (void)oscore_option;
  (void)oscore_option_len;
  (void)sender_cred;
#endif /* ! COAP_OSCORE_GROUP_SUPPORT */

#if COAP_OSCORE_GROUP_SUPPORT
  if (mode != OSCORE_MODE_SINGLE) {
    if ((len = oscore_cbor_put_array(&external_aad_ptr, &rem_size, 9)) == 0)
      goto fail;
    external_aad_len += len;
  } else {
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    if ((len = oscore_cbor_put_array(&external_aad_ptr, &rem_size, 5)) == 0)
      goto fail;
    external_aad_len += len;
#if COAP_OSCORE_GROUP_SUPPORT
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  /* oscore_version, always "1" */
  if ((len = oscore_cbor_put_unsigned(&external_aad_ptr, &rem_size, 1)) == 0)
    goto fail;
  external_aad_len += len;

#if COAP_OSCORE_GROUP_SUPPORT
  if (mode == OSCORE_MODE_SINGLE) {
#endif /* COAP_OSCORE_GROUP_SUPPORT */
    /* Algorithms array with one item*/
    if ((len = oscore_cbor_put_array(&external_aad_ptr, &rem_size, 1)) == 0)
      goto fail;
    external_aad_len += len;

    /* Encryption Algorithm   */
    if ((len = oscore_cbor_put_number(&external_aad_ptr, &rem_size, ctx->aead_alg)) == 0)
      goto fail;
    external_aad_len += len;
#if COAP_OSCORE_GROUP_SUPPORT
  } else {
    /*
     * Algorithms array with 4 items. RFC 10021 Section 3.4: each entry is the
     * algorithm from the Common Context, "regardless of whether the endpoint
     * supports" the group or the pairwise mode, and the CBOR simple value null
     * only if it is not set.
     */
    if ((len = oscore_cbor_put_array(&external_aad_ptr, &rem_size, 4)) == 0)
      goto fail;
    external_aad_len += len;
    /* alg_aead */
    if (ctx->aead_alg) {
      if ((len = oscore_cbor_put_number(&external_aad_ptr, &rem_size, ctx->aead_alg)) == 0)
        goto fail;
      external_aad_len += len;
    } else {
      if ((len = oscore_cbor_put_nil(&external_aad_ptr, &rem_size)) == 0)
        goto fail;
      external_aad_len += len;
    }
    /* alg_group_enc */
    if (ctx->alg_group_enc) {
      if ((len = oscore_cbor_put_number(&external_aad_ptr,
                                        &rem_size,
                                        ctx->alg_group_enc)) == 0)
        goto fail;
      external_aad_len += len;
    } else {
      if ((len = oscore_cbor_put_nil(&external_aad_ptr, &rem_size)) == 0)
        goto fail;
      external_aad_len += len;
    }
    /* alg_signature */
    if (ctx->alg_signature) {
      if ((len = oscore_cbor_put_number(&external_aad_ptr, &rem_size, ctx->alg_signature)) == 0)
        goto fail;
      external_aad_len += len;
    } else {
      if ((len = oscore_cbor_put_nil(&external_aad_ptr, &rem_size)) == 0)
        goto fail;
      external_aad_len += len;
    }
    /* alg_pairwise_key_agreement */
    if (ctx->alg_pairwise_key_agreement) {
      if ((len = oscore_cbor_put_number(&external_aad_ptr,
                                        &rem_size,
                                        ctx->alg_pairwise_key_agreement)) == 0)
        goto fail;
      external_aad_len += len;
    } else {
      if ((len = oscore_cbor_put_nil(&external_aad_ptr, &rem_size)) == 0)
        goto fail;
      external_aad_len += len;
    }
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */

  /* request_kid */
  if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                   &rem_size,
                                   cose->key_id.s,
                                   cose->key_id.length)) == 0)
    goto fail;
  external_aad_len += len;

  /* request_piv */
  if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                   &rem_size,
                                   cose->partial_iv.s,
                                   cose->partial_iv.length)) == 0)
    goto fail;
  external_aad_len += len;

  /* options */
  /* Put integrity protected options, at present there are none. */
  if ((len = oscore_cbor_put_bytes(&external_aad_ptr, &rem_size, NULL, 0)) == 0)
    goto fail;
  external_aad_len += len;

#if COAP_OSCORE_GROUP_SUPPORT
  if (mode != OSCORE_MODE_SINGLE) {
    /* request_kid_context */
    if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                     &rem_size,
                                     ctx->id_context ? ctx->id_context->s : NULL,
                                     ctx->id_context ? ctx->id_context->length : 0)) == 0)
      goto fail;
    external_aad_len += len;
    /* OSCORE_option */
    if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                     &rem_size,
                                     oscore_option,
                                     oscore_option_len)) == 0)
      goto fail;
    external_aad_len += len;
    /* sender_cred */
    if (sender_cred->cred_type == OSCORE_AUTH_CRED_CCS) {
      if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                       &rem_size,
                                       sender_cred->auth_cred->s,
                                       sender_cred->auth_cred->length)) == 0)
        goto fail;
      external_aad_len += len;
    } else {
      if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                       &rem_size,
                                       sender_cred->pub_der->s,
                                       sender_cred->pub_der->length)) == 0)
        goto fail;
      external_aad_len += len;
    }
    /* gm_cred */
    if (ctx->gm_cred) {
      if (ctx->gm_cred->cred_type == OSCORE_AUTH_CRED_CCS) {
        if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                         &rem_size,
                                         ctx->gm_cred->auth_cred->s,
                                         ctx->gm_cred->auth_cred->length)) == 0)
          goto fail;
        external_aad_len += len;
      } else {
        if ((len = oscore_cbor_put_bytes(&external_aad_ptr,
                                         &rem_size,
                                         ctx->gm_cred->pub_der->s,
                                         ctx->gm_cred->pub_der->length)) == 0)
          goto fail;
        external_aad_len += len;
      }
    } else {
      if ((len = oscore_cbor_put_nil(&external_aad_ptr, &rem_size)) == 0)
        goto fail;
      external_aad_len += len;
    }
  }
#endif /* COAP_OSCORE_GROUP_SUPPORT */
  return external_aad_len;

fail:
  coap_log_info("oscore_prepare_e_aad: Buffer size too small: %" PRIuS "\n", external_aad_size);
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
      uint8_t *ptr = &option_buffer[offset+1];
      size_t wrap_len;

      if (rem_space < 1)
        return -1;
      /* The length byte goes into option_buffer[offset] and the wrapped
         kid_context starts at option_buffer[offset+1], so take the length
         byte off rem_space before it is passed on as the space left at ptr. */
      rem_space -= 1;
      /* rem_space is further updated by oscore_cbor_put_bytes() */
      wrap_len = oscore_cbor_put_bytes(&ptr, &rem_space,
                                       cose->kid_context.s,
                                       cose->kid_context.length);
      if (wrap_len == 0)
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
  size_t len;
  char countersig0[] = "CounterSignature0";

  if ((len = oscore_cbor_put_array(&sig_ptr, &rem_size, 5)) == 0)
    return 0;
  sig_len += len;
  /* 1. "CounterSignature0" */
  if ((len = oscore_cbor_put_text(&sig_ptr,
                                  &rem_size,
                                  countersig0,
                                  strlen(countersig0))) == 0)
    return 0;
  sig_len += len;
  /* 2. Protected attributes from target structure */
  if ((len = oscore_cbor_put_bytes(&sig_ptr, &rem_size, NULL, 0)) == 0)
    return 0;
  sig_len += len;
  /* 3. Protected attributes from signer structure */
  if ((len = oscore_cbor_put_bytes(&sig_ptr, &rem_size, NULL, 0)) == 0)
    return 0;
  sig_len += len;
  /* 4. External AAD */
  if ((len = oscore_cbor_put_bytes(&sig_ptr, &rem_size, e_aad_buffer, e_aad_len)) == 0)
    return 0;
  sig_len += len;
  /* 5. Payload */
  if ((len = oscore_cbor_put_bytes(&sig_ptr, &rem_size, text, text_len)) == 0)
    return 0;
  sig_len += len;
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
  size_t ret = 0;
  size_t len;
  size_t rem_size = aad_size;
  char encrypt0[] = "Encrypt0";

  (void)aad_size; /* TODO */
  /* Creating the AAD */
  if ((len = oscore_cbor_put_array(&aad_buffer, &rem_size, 3)) == 0)
    goto fail;
  ret += len;

  /* 1. "Encrypt0" */
  if ((len = oscore_cbor_put_text(&aad_buffer, &rem_size, encrypt0, strlen(encrypt0))) == 0)
    goto fail;
  ret += len;

  /* 2. Empty h'' entry */
  if ((len = oscore_cbor_put_bytes(&aad_buffer, &rem_size, NULL, 0)) == 0)
    goto fail;
  ret += len;

  /* 3. External AAD */
  if ((len = oscore_cbor_put_bytes(&aad_buffer,
                                   &rem_size,
                                   external_aad_buffer,
                                   external_aad_len)) == 0)
    goto fail;
  ret += len;

  return ret;

fail:
  coap_log_info("oscore_prepare_aad: Buffer size too small: %" PRIuS "\n", aad_size);
  return 0;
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
