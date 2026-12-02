#include <stdint.h>
#include <stddef.h>

#include "coap3/coap_internal.h"

/* Minimal harness: parse an ASN.1 object with libcoap's certificate helper. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  coap_binary_t *spki = get_asn1_spki(data, size);
  if (spki) {
    coap_delete_binary(spki);
  }
  return 0;
}
