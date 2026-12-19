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
 * @file oscore_cbor.c
 * @brief An implementation of the Concise Binary Object Representation (RFC).
 *
 * \author
 *      Martin Gunnarsson  <martin.gunnarsson@ri.se>
 * extended for libcoap by Peter van der Stok
 *                         <consultancy@vanderstok.org>
 * on request of Fairhair alliance.
 * adapted for libcoap integration
 *      Jon Shallow <supjps-libcoap@jpshallow.com>
 *
 */

#include "coap3/coap_libcoap_build.h"

#if COAP_OSCORE_SUPPORT

#include <string.h>

static size_t
util_write_byte(uint8_t **buffer, size_t *buf_size, uint8_t value) {
  if (*buf_size < 1 || *buffer == NULL)
    return 0;
  (*buf_size)--;
  **buffer = value;
  (*buffer)++;
  return 1;
}

static size_t
put_major_type(uint8_t **buffer,
               size_t *buf_size,
               uint8_t major_bits,
               uint64_t value) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, value);

  if (nb == 0)
    return 0;
  *pt = (uint8_t)(*pt | major_bits);
  return nb;
}

static size_t
put_string_bytes(uint8_t **buffer,
                 size_t *buf_size,
                 uint8_t major_bits,
                 const uint8_t *data,
                 size_t data_len) {
  uint8_t *st_buf = *buffer;
  size_t st_size = *buf_size;
  size_t nb;

  if (data_len > 0 && data == NULL)
    return 0;
  nb = put_major_type(buffer, buf_size, major_bits, data_len);
  if (nb == 0)
    return 0;
  if (*buf_size < data_len) {
    *buffer = st_buf;
    *buf_size = st_size;
    return 0;
  }
  if (data_len > 0) {
    memcpy(*buffer, data, data_len);
    (*buffer) += data_len;
    (*buf_size) -= data_len;
  }
  return nb + data_len;
}

size_t
oscore_cbor_put_nil(uint8_t **buffer, size_t *buf_size) {
  return util_write_byte(buffer, buf_size, 0xF6);
}

size_t
oscore_cbor_put_true(uint8_t **buffer, size_t *buf_size) {
  return util_write_byte(buffer, buf_size, 0xF5);
}

size_t
oscore_cbor_put_false(uint8_t **buffer, size_t *buf_size) {
  return util_write_byte(buffer, buf_size, 0xF4);
}

size_t
oscore_cbor_put_text(uint8_t **buffer,
                     size_t *buf_size,
                     const char *text,
                     size_t text_len) {
  return put_string_bytes(buffer, buf_size, 0x60, (const uint8_t *)text, text_len);
}

size_t
oscore_cbor_put_array(uint8_t **buffer, size_t *buf_size, size_t elements) {
  return put_major_type(buffer, buf_size, 0x80, elements);
}

size_t
oscore_cbor_put_bytes(uint8_t **buffer,
                      size_t *buf_size,
                      const uint8_t *bytes,
                      size_t bytes_len) {
  return put_string_bytes(buffer, buf_size, 0x40, bytes, bytes_len);
}

size_t
oscore_cbor_put_map(uint8_t **buffer, size_t *buf_size, size_t elements) {
  return put_major_type(buffer, buf_size, 0xa0, elements);
}

size_t
oscore_cbor_put_number(uint8_t **buffer, size_t *buf_size, int64_t value) {
  if (value < 0)
    return put_major_type(buffer, buf_size, 0x20, (uint64_t)(-(value + 1)));
  else
    return oscore_cbor_put_unsigned(buffer, buf_size, (uint64_t)value);
}

size_t
oscore_cbor_put_simple_value(uint8_t **buffer,
                             size_t *buf_size,
                             uint8_t value) {
  /* RFC 8949 Section 3.3: simple values 24..31 are reserved/ill-formed */
  if (value >= 24 && value <= 31)
    return 0;
  return put_major_type(buffer, buf_size, 0xe0, value);
}

size_t
oscore_cbor_put_tag(uint8_t **buffer, size_t *buf_size, uint64_t value) {
  return put_major_type(buffer, buf_size, 0xc0, value);
}

size_t
oscore_cbor_put_negative(uint8_t **buffer, size_t *buf_size, int64_t value) {
  if (value <= 0)
    return 0;
  return put_major_type(buffer, buf_size, 0x20, (uint64_t)(value - 1));
}

static void
put_b_f(uint8_t **buffer, uint64_t value, uint8_t nr) {
  uint8_t *pt = *buffer - 1;
  uint64_t vv = value;
  for (int q = nr; q > -1; q--) {
    (*pt--) = (uint8_t)(vv & 0xff);
    vv = (vv >> 8);
  }
}

size_t
oscore_cbor_put_unsigned(uint8_t **buffer, size_t *buf_size, uint64_t value) {
  if (*buffer == NULL)
    return 0;
  if (value < 0x18) { /* small value half a byte */
    if (*buf_size < 1)
      return 0;
    (*buf_size)--;
    (**buffer) = (uint8_t)value;
    (*buffer)++;
    return 1;
  } else if (value < 0x100) {
    /* one byte uint8_t  */
    if (*buf_size < 2)
      return 0;
    (*buf_size) -= 2;
    (**buffer) = (0x18);
    *buffer = (*buffer) + 2;
    put_b_f(buffer, value, 0);
    return 2;
  } else if (value < 0x10000) {
    /* 2 bytes uint16_t     */
    if (*buf_size < 3)
      return 0;
    (*buf_size) -= 3;
    (**buffer) = (0x19);
    *buffer = (*buffer) + 3;
    put_b_f(buffer, value, 1);
    return 3;
  } else if (value < 0x100000000ULL) {
    /* 4 bytes uint32_t   */
    if (*buf_size < 5)
      return 0;
    (*buf_size) -= 5;
    (**buffer) = (0x1a);
    *buffer = (*buffer) + 5;
    put_b_f(buffer, value, 3);
    return 5;
  } else { /*if(value > 0xffffffff)*/
    /* 8 bytes uint64_t  */
    if (*buf_size < 9)
      return 0;
    (*buf_size) -= 9;
    (**buffer) = (0x1b);
    *buffer = (*buffer) + 9;
    put_b_f(buffer, value, 7);
    return 9;
  }
}

static size_t oscore_cbor_skip_value_depth(const uint8_t **data,
                                           size_t *buf_len,
                                           size_t depth);

static uint8_t
get_byte_inc(const uint8_t **buffer, size_t *buf_len) {
  if (*buf_len < 1)
    return 0;
  (*buf_len)--;
  return ((*buffer)++)[0];
}

uint8_t
oscore_cbor_get_next_element(const uint8_t **buffer, size_t *buf_len) {
  if (*buf_len == 0)
    return CBOR_INVALID_TYPE;
  return (*buffer)[0] >> 5;
}

uint8_t
oscore_cbor_get_element_size_checked(const uint8_t **buffer,
                                     size_t *buf_len,
                                     uint64_t *value) {
  uint8_t control;
  size_t num;
  uint64_t size = 0;

  if (*buf_len == 0)
    return 1;
  control = (*buffer)[0] & 0x1f;
  if (control < 0x18) {
    (*buffer)++;
    (*buf_len)--;
    *value = (uint64_t)control;
    return 0;
  }
  if (control > 0x1b) {
    /* RFC 8949: additional info 28..30 are reserved, 31 is indefinite-length */
    return 1;
  }
  num = (size_t)1 << (control - 0x18);
  if (*buf_len < 1 + num)
    return 1;
  (*buffer)++;
  (*buf_len)--;
  for (size_t i = 0; i < num; i++) {
    size = (size << 8) | (*buffer)[0];
    (*buffer)++;
    (*buf_len)--;
  }
  *value = size;
  return 0;
}

uint8_t
oscore_cbor_get_length_checked(const uint8_t **buffer,
                               size_t *buf_len,
                               size_t *length) {
  const uint8_t *st_buf = *buffer;
  size_t st_len = *buf_len;
  uint64_t raw = 0;

  if (oscore_cbor_get_element_size_checked(buffer, buf_len, &raw) != 0)
    return 1;
  if (raw != (uint64_t)(size_t)raw) {
    *buffer = st_buf;
    *buf_len = st_len;
    return 1;
  }
  *length = (size_t)raw;
  return 0;
}

/* oscore_cbor_get_element_size returns
 *   - size of byte strings of character strings
 *   - size of array
 *   - size of map
 *   - value of unsigned integer
 */

uint64_t
oscore_cbor_get_element_size(const uint8_t **buffer, size_t *buf_len) {
  uint64_t size = 0;

  if (oscore_cbor_get_element_size_checked(buffer, buf_len, &size) != 0)
    return 0;
  return size;
}

uint8_t
oscore_cbor_elem_contained(const uint8_t *data, size_t *buf_len) {
  const uint8_t *buf = data;
  size_t t_buf_len;

  if (data == NULL || buf_len == NULL || *buf_len == 0)
    return 0;
  t_buf_len = *buf_len;
  return oscore_cbor_skip_value_depth(&buf, &t_buf_len, 0) > 0 ? 1 : 0;
}

int64_t
oscore_cbor_get_negative_integer(const uint8_t **buffer, size_t *buf_len) {
  uint64_t val = 0;

  if (oscore_cbor_get_element_size_checked(buffer, buf_len, &val) != 0)
    return 0;
  if (val > (uint64_t)INT64_MAX)
    return 0;
  return -(int64_t)val - 1;
}

uint64_t
oscore_cbor_get_unsigned_integer(const uint8_t **buffer, size_t *buf_len) {
  return oscore_cbor_get_element_size(buffer, buf_len);
}

/*
 * oscore_cbor_get_number
 *
 * gets a negative or positive number from data
 * OK: return 0 ; NOK: return 1
 */
uint8_t
oscore_cbor_get_number(const uint8_t **data, size_t *buf_len, int64_t *value) {
  const uint8_t *st_data = *data;
  size_t st_len = *buf_len;
  uint8_t elem = oscore_cbor_get_next_element(data, buf_len);
  uint64_t raw = 0;

  if (elem == CBOR_UNSIGNED_INTEGER) {
    if (oscore_cbor_get_element_size_checked(data, buf_len, &raw) != 0 ||
        raw > (uint64_t)INT64_MAX) {
      *data = st_data;
      *buf_len = st_len;
      return 1;
    }
    *value = (int64_t)raw;
    return 0;
  } else if (elem == CBOR_NEGATIVE_INTEGER) {
    if (oscore_cbor_get_element_size_checked(data, buf_len, &raw) != 0 ||
        raw > (uint64_t)INT64_MAX) {
      *data = st_data;
      *buf_len = st_len;
      return 1;
    }
    *value = -(int64_t)raw - 1;
    return 0;
  } else {
    return 1;
  }
}

/*
 * oscore_cbor_get_simple_value
 *
 * gets a simple value from data
 * OK: return 0 ; NOK: return 1
 */
uint8_t
oscore_cbor_get_simple_value(const uint8_t **data, size_t *buf_len, uint8_t *value) {
  uint8_t elem = oscore_cbor_get_next_element(data, buf_len);
  uint8_t ai;

  if (elem != CBOR_SIMPLE_VALUE)
    return 1;
  ai = (*data)[0] & 0x1f;
  if (ai < 0x18) {
    (*data)++;
    (*buf_len)--;
    *value = ai;
    return 0;
  }
  if (ai == 0x18) {
    if (*buf_len < 2 || (*data)[1] < 32)
      return 1;
    *value = (*data)[1];
    (*data) += 2;
    (*buf_len) -= 2;
    return 0;
  }
  return 1;
}

void
oscore_cbor_get_string(const uint8_t **buffer, size_t *buf_len, char *str, size_t size) {
  for (size_t i = 0; i < size; i++) {
    *str++ = (char)get_byte_inc(buffer, buf_len);
  }
}

void
oscore_cbor_get_array(const uint8_t **buffer, size_t *buf_len, uint8_t *arr, size_t size) {
  for (size_t i = 0; i < size; i++) {
    *arr++ = get_byte_inc(buffer, buf_len);
  }
}

/* oscore_cbor_get_string_array
 * fills the the size and the array from the cbor element
 */
uint8_t
oscore_cbor_get_string_array(const uint8_t **data, size_t *buf_len,
                             uint8_t **result,
                             size_t *len) {
  const uint8_t *st_data = *data;
  size_t st_len = *buf_len;
  uint8_t elem = oscore_cbor_get_next_element(data, buf_len);
  size_t elem_len = 0;

  *result = NULL;
  *len = 0;
  if (elem != CBOR_TEXT_STRING && elem != CBOR_BYTE_STRING)
    return 1;
  if (oscore_cbor_get_length_checked(data, buf_len, &elem_len) != 0 ||
      elem_len > *buf_len) {
    *data = st_data;
    *buf_len = st_len;
    return 1;
  }
  if (elem_len > 0) {
    void *rs = coap_malloc_type(COAP_STRING, elem_len);
    if (rs == NULL) {
      *data = st_data;
      *buf_len = st_len;
      return 1;
    }
    *result = (uint8_t *)rs;
    if (elem == CBOR_TEXT_STRING)
      oscore_cbor_get_string(data, buf_len, (char *)*result, elem_len);
    else
      oscore_cbor_get_array(data, buf_len, *result, elem_len);
  }
  *len = elem_len;
  return 0;
}

/* oscore_cbor_skip_value_depth
 *  returns number of CBOR bytes skipped, or 0 on malformed/truncated/deep input
 */
static size_t
oscore_cbor_skip_value_depth(const uint8_t **data,
                             size_t *buf_len,
                             size_t depth) {
  const uint8_t *st_data = *data;
  size_t st_len = *buf_len;
  uint8_t elem;
  uint64_t val = 0;
  size_t head_len;
  size_t size;

  if (depth >= OSCORE_CBOR_MAX_DEPTH || *buf_len == 0)
    return 0;

  elem = (*data)[0] >> 5;
  switch (elem) {
  case CBOR_UNSIGNED_INTEGER:
  case CBOR_NEGATIVE_INTEGER:
    if (oscore_cbor_get_element_size_checked(data, buf_len, &val) != 0)
      goto fail;
    return st_len - *buf_len;

  case CBOR_BYTE_STRING:
  case CBOR_TEXT_STRING:
    if (oscore_cbor_get_element_size_checked(data, buf_len, &val) != 0)
      goto fail;
    head_len = st_len - *buf_len;
    if (val > *buf_len)
      goto fail;
    *data += (size_t)val;
    *buf_len -= (size_t)val;
    return head_len + (size_t)val;

  case CBOR_ARRAY:
    if (oscore_cbor_get_element_size_checked(data, buf_len, &val) != 0)
      goto fail;
    size = st_len - *buf_len;
    /* Every CBOR array element consumes at least one byte. */
    if (val > *buf_len)
      goto fail;
    for (size_t qq = 0; qq < (size_t)val; qq++) {
      size_t value_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);
      if (value_size == 0)
        goto fail;
      size += value_size;
    }
    return size;

  case CBOR_MAP:
    if (oscore_cbor_get_element_size_checked(data, buf_len, &val) != 0)
      goto fail;
    size = st_len - *buf_len;
    /* Every CBOR map pair consumes at least two bytes. */
    if (val > *buf_len / 2)
      goto fail;
    for (size_t qq = 0; qq < (size_t)val; qq++) {
      size_t key_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);
      size_t value_size;
      if (key_size == 0)
        goto fail;
      size += key_size;
      value_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);
      if (value_size == 0)
        goto fail;
      size += value_size;
    }
    return size;

  case CBOR_TAG: {
    size_t tagged_size;
    if (oscore_cbor_get_element_size_checked(data, buf_len, &val) != 0)
      goto fail;
    size = st_len - *buf_len;
    tagged_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);
    if (tagged_size == 0)
      goto fail;
    return size + tagged_size;
  }

  case CBOR_SIMPLE_VALUE: {
    uint8_t ai = (*data)[0] & 0x1f;
    size_t total;
    if (ai < 0x18) {
      total = 1;
    } else if (ai == 0x18) {
      /* RFC 8949 Section 3.3: 1-byte simple values must be 32..255 */
      if (*buf_len < 2 || (*data)[1] < 32)
        goto fail;
      total = 2;
    } else if (ai == 0x19) {
      total = 3; /* IEEE 754 binary16 */
    } else if (ai == 0x1a) {
      total = 5; /* IEEE 754 binary32 */
    } else if (ai == 0x1b) {
      total = 9; /* IEEE 754 binary64 */
    } else {
      goto fail;
    }
    if (*buf_len < total)
      goto fail;
    *data += total;
    *buf_len -= total;
    return total;
  }

  default:
    goto fail;
  } /* switch */

fail:
  *data = st_data;
  *buf_len = st_len;
  return 0;
}

/* oscore_cbor_strip value
 * strips the value of the cbor element into result
 *  and returns size
 */
uint8_t
oscore_cbor_strip_value(const uint8_t **data, size_t *buf_len, uint8_t **result, size_t *len) {
  const uint8_t *st_data = *data;
  size_t st_buf_len = *buf_len;
  size_t size = oscore_cbor_skip_value_depth(data, buf_len, 0);

  *result = NULL;
  *len = 0;
  if (size == 0 || size > st_buf_len) {
    *data = st_data;
    *buf_len = st_buf_len;
    return 1;
  }
  *result = coap_malloc_type(COAP_STRING, size);
  if (*result == NULL) {
    *data = st_data;
    *buf_len = st_buf_len;
    return 1;
  }
  memcpy(*result, st_data, size);
  *len = size;
  return 0;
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
