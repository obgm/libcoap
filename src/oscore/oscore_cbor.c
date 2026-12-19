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

static void
util_write_byte(uint8_t **buffer, size_t *buf_size, uint8_t value) {
  if (*buf_size < 1)
    return;
  (*buf_size)--;
  **buffer = value;
  (*buffer)++;
}

size_t
oscore_cbor_put_nil(uint8_t **buffer, size_t *buf_size) {
  if (*buf_size < 1)
    return 0;
  util_write_byte(buffer, buf_size, 0xF6);
  return 1;
}

size_t
oscore_cbor_put_true(uint8_t **buffer, size_t *buf_size) {
  if (*buf_size < 1)
    return 0;
  util_write_byte(buffer, buf_size, 0xF5);
  return 1;
}

size_t
oscore_cbor_put_false(uint8_t **buffer, size_t *buf_size) {
  if (*buf_size < 1)
    return 0;
  util_write_byte(buffer, buf_size, 0xF4);
  return 1;
}

size_t
oscore_cbor_put_text(uint8_t **buffer,
                     size_t *buf_size,
                     const char *text,
                     size_t text_len) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, text_len);
  if (nb == 0)
    return 0;
  if (*buf_size < text_len) {
    *buffer = pt;
    *buf_size += nb;
    return 0;
  }
  (*buf_size) -= text_len;
  *pt = (*pt | 0x60);
  if (text_len)
    memcpy(*buffer, text, text_len);
  (*buffer) += text_len;
  return nb + text_len;
}

size_t
oscore_cbor_put_array(uint8_t **buffer, size_t *buf_size, size_t elements) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, elements);
  if (nb == 0)
    return 0;
  *pt = (*pt | 0x80);
  return nb;
}

size_t
oscore_cbor_put_bytes(uint8_t **buffer,
                      size_t *buf_size,
                      const uint8_t *bytes,
                      size_t bytes_len) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, bytes_len);
  if (nb == 0)
    return 0;
  if (*buf_size < bytes_len) {
    *buffer = pt;
    *buf_size += nb;
    return 0;
  }
  (*buf_size) -= bytes_len;
  *pt = (*pt | 0x40);
  if (bytes_len)
    memcpy(*buffer, bytes, bytes_len);
  (*buffer) += bytes_len;
  return nb + bytes_len;
}

size_t
oscore_cbor_put_map(uint8_t **buffer, size_t *buf_size, size_t elements) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, elements);
  if (nb == 0)
    return 0;
  *pt = (*pt | 0xa0);
  return nb;
}

size_t
oscore_cbor_put_number(uint8_t **buffer, size_t *buf_size, int64_t value) {
  if (value < 0) {
    uint64_t neg = (uint64_t)(-(value + 1));
    uint8_t *pt = *buffer;
    size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, neg);
    if (nb == 0)
      return 0;
    *pt = (*pt | 0x20);
    return nb;
  } else {
    return oscore_cbor_put_unsigned(buffer, buf_size, (uint64_t)value);
  }
}

size_t
oscore_cbor_put_simple_value(uint8_t **buffer,
                             size_t *buf_size,
                             uint8_t value) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, value);
  if (nb == 0)
    return 0;
  *pt = (*pt | 0xe0);
  return nb;
}

size_t
oscore_cbor_put_tag(uint8_t **buffer, size_t *buf_size, uint64_t value) {
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, value);
  if (nb == 0)
    return 0;
  *pt = (*pt | 0xc0);
  return nb;
}

size_t
oscore_cbor_put_negative(uint8_t **buffer, size_t *buf_size, int64_t value) {
  if (value <= 0)
    return 0;
  value--;
  uint8_t *pt = *buffer;
  size_t nb = oscore_cbor_put_unsigned(buffer, buf_size, (uint64_t)value);
  if (nb == 0)
    return 0;
  *pt = (*pt | 0x20);
  return nb;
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
  if (value < 0x18) { /* small value half a byte */
    if (*buf_size < 1)
      return 0;
    (*buf_size)--;
    (**buffer) = (uint8_t)value;
    (*buffer)++;
    return 1;
  } else if ((value > 0x17) && (value < 0x100)) {
    /* one byte uint8_t  */
    if (*buf_size < 2)
      return 0;
    (*buf_size) -= 2;
    (**buffer) = (0x18);
    *buffer = (*buffer) + 2;
    put_b_f(buffer, value, 0);
    return 2;
  } else if ((value > 0xff) && (value < 0x10000)) {
    /* 2 bytes uint16_t     */
    if (*buf_size < 3)
      return 0;
    (*buf_size) -= 3;
    (**buffer) = (0x19);
    *buffer = (*buffer) + 3;
    put_b_f(buffer, value, 1);
    return 3;
  } else if ((value > 0xffff) && (value < 0x100000000)) {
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

static uint8_t
get_byte(const uint8_t **buffer, size_t *buf_len) {
  (void)buf_len;
  if (*buf_len == 0)
    return 0;
  return (*buffer)[0];
}

static uint8_t
get_byte_inc(const uint8_t **buffer, size_t *buf_len) {
  if (*buf_len < 1)
    return 0;
  (*buf_len)--;
  return ((*buffer)++)[0];
}

uint8_t
oscore_cbor_get_next_element(const uint8_t **buffer, size_t *buf_len) {
  uint8_t element = get_byte(buffer, buf_len);
  return element >> 5;
}

/* oscore_cbor_get_element_size returns
 *   - size of byte strings of character strings
 *   - size of array
 *   - size of map
 *   - value of unsigned integer
 */

uint64_t
oscore_cbor_get_element_size(const uint8_t **buffer, size_t *buf_len) {
  uint8_t control = get_byte_inc(buffer, buf_len) & 0x1f;
  uint64_t size;

  if (control < 0x18) {
    size = (uint64_t)control;
  } else {
    control = control & 0x3;
    int num = 1 << control;
    size = 0;
    size_t getal;
    for (int i = 0; i < num; i++) {
      getal = get_byte_inc(buffer, buf_len);
      size = (size << 8) + getal;
    }
  }
  return size;
}

uint8_t
oscore_cbor_elem_contained(const uint8_t *data, size_t *buf_len) {
  const uint8_t *buf = data;
  size_t t_buf_len = *buf_len;
  uint64_t size = oscore_cbor_get_element_size(&buf, &t_buf_len);

  return size ? 1 : 0;
}

int64_t
oscore_cbor_get_negative_integer(const uint8_t **buffer, size_t *buf_len) {
  return (int64_t)((uint64_t)(-1) - oscore_cbor_get_element_size(buffer, buf_len));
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
  uint8_t elem = oscore_cbor_get_next_element(data, buf_len);
  if (elem == CBOR_UNSIGNED_INTEGER) {
    *value = oscore_cbor_get_unsigned_integer(data, buf_len);
    return 0;
  } else if (elem == CBOR_NEGATIVE_INTEGER) {
    *value = oscore_cbor_get_negative_integer(data, buf_len);
    return 0;
  } else
    return 1;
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
  if (elem == CBOR_SIMPLE_VALUE) {
    *value = get_byte_inc(data, buf_len) & 0x1f;
    return 0;
  } else
    return 1;
}

void
oscore_cbor_get_string(const uint8_t **buffer, size_t *buf_len, char *str, size_t size) {
  (void)buf_len;
  for (size_t i = 0; i < size; i++) {
    *str++ = (char)get_byte_inc(buffer, buf_len);
  }
}

void
oscore_cbor_get_array(const uint8_t **buffer, size_t *buf_len, uint8_t *arr, size_t size) {
  (void)buf_len;
  for (size_t i = 0; i < size; i++) {
    *arr++ = get_byte_inc(buffer, buf_len);
  }
}

/* oscore_cbor_get_string_array
 * fills the the size and the array from the cbor element
 */
#define OSCORE_CBOR_MAX_DEPTH 64

uint8_t
oscore_cbor_get_string_array(const uint8_t **data, size_t *buf_len,
                             uint8_t **result,
                             size_t *len) {
  const uint8_t *st_data = *data;
  size_t st_buf_len = *buf_len;
  uint8_t elem;
  uint8_t control;
  size_t header_len;
  uint64_t elem_size;
  void *rs;

  *result = NULL;
  *len = 0;
  if (*buf_len == 0)
    return 1;
  elem = oscore_cbor_get_next_element(data, buf_len);
  if (elem != CBOR_TEXT_STRING && elem != CBOR_BYTE_STRING)
    return 1;
  control = get_byte(data, buf_len) & 0x1f;
  if (control < 0x18) {
    header_len = 1;
  } else if (control < 0x1c) {
    header_len = (size_t)1 + ((size_t)1 << (control & 0x3));
  } else {
    return 1;
  }
  if (*buf_len < header_len)
    return 1;
  elem_size = oscore_cbor_get_element_size(data, buf_len);
  if (elem_size > *buf_len) {
    *data = st_data;
    *buf_len = st_buf_len;
    return 1;
  }
  *len = (size_t)elem_size;
  rs = coap_malloc_type(COAP_STRING, *len);
  if (*len > 0 && rs == NULL) {
    *data = st_data;
    *buf_len = st_buf_len;
    *len = 0;
    return 1;
  }
  *result = (uint8_t *)rs;
  if (elem == CBOR_TEXT_STRING) {
    oscore_cbor_get_string(data, buf_len, (char *)*result, *len);
  } else {
    oscore_cbor_get_array(data, buf_len, *result, *len);
  }
  return 0; /* all is well */
}

/* oscore_cbor_skip value
 *  returns number of CBOR bytes
 */
static size_t
oscore_cbor_skip_value_depth(const uint8_t **data, size_t *buf_len,
                             unsigned int depth) {
  if (*buf_len == 0 || depth >= OSCORE_CBOR_MAX_DEPTH)
    return 0;

  uint8_t elem = oscore_cbor_get_next_element(data, buf_len);
  uint8_t control = get_byte(data, buf_len) & 0x1f;
  uint64_t count = 0; /* number of elements in array or map */
  size_t nb = 0;   /* number of elements in array or map */
  size_t num = 0;  /* number of bytes of length or number */
  size_t size = 0; /* size of value to be skipped */
  if (control < 0x18) {
    num = 1;
  } else if (control < 0x1c) {
    control = control & 0x3;
    num = (size_t)1 + ((size_t)1 << control);
  } else {
    return 0;
  }
  if (*buf_len < num)
    return 0;
  switch (elem) {
  case CBOR_UNSIGNED_INTEGER:
  case CBOR_NEGATIVE_INTEGER:
    *buf_len -= num;
    *data = *data + num;
    size = num;
    break;
  case CBOR_BYTE_STRING:
  case CBOR_TEXT_STRING:
    count = oscore_cbor_get_element_size(data, buf_len);
    if (count > *buf_len)
      return 0;
    size = num + (size_t)count;
    *buf_len -= (size_t)count;
    (*data) = (*data) + (size_t)count;
    break;
  case CBOR_ARRAY:
    count = oscore_cbor_get_element_size(data, buf_len);
    size = num;
    /* Every CBOR array element consumes at least one byte. */
    if (count > *buf_len)
      return 0;
    nb = (size_t)count;
    for (size_t qq = 0; qq < nb; qq++) {
      size_t value_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);

      if (value_size == 0)
        return 0;
      size += value_size;
    }
    break;
  case CBOR_MAP:
    count = oscore_cbor_get_element_size(data, buf_len);
    size = num;
    /* Every CBOR map pair consumes at least two bytes. */
    if (count > *buf_len / 2)
      return 0;
    nb = (size_t)count;
    for (size_t qq = 0; qq < nb; qq++) {
      size_t key_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);
      size_t value_size;

      if (key_size == 0)
        return 0;
      size += key_size;
      value_size = oscore_cbor_skip_value_depth(data, buf_len, depth + 1);
      if (value_size == 0)
        return 0;
      size += value_size;
    }
    break;
  case CBOR_TAG:
    *buf_len -= num;
    (*data) += num;
    size = num;
    break;
  default:
    return 0;
    break;
  } /* switch */
  return size;
}

static size_t
oscore_cbor_skip_value(const uint8_t **data, size_t *buf_len) {
  return oscore_cbor_skip_value_depth(data, buf_len, 0);
}

/* oscore_cbor_strip value
 * strips the value of the cbor element into result
 *  and returns size
 */
uint8_t
oscore_cbor_strip_value(const uint8_t **data, size_t *buf_len, uint8_t **result, size_t *len) {
  const uint8_t *st_data = *data;
  size_t st_buf_len = *buf_len;
  size_t size = oscore_cbor_skip_value(data, buf_len);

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
  for (size_t qq = 0; qq < size; qq++)
    (*result)[qq] = st_data[qq];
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
