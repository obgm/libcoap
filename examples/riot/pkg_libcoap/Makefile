PKG_NAME=libcoap
PKG_URL=https://github.com/obgm/libcoap
# develop branch as of 11th December 2026
PKG_VERSION=c03a062d3e5b7d5fb3ee9ad1e8cb35f235145510
PKG_LICENSE=BSD-2-Clause

include $(RIOTBASE)/pkg/pkg.mk

LIBCOAP_MODULES = libcoap

ifneq (,$(filter libcoap_oscore,$(USEMODULE)))
  LIBCOAP_MODULES += libcoap_oscore
endif

all: $(LIBCOAP_MODULES)

libcoap:
	$(QQ)@cp $(PKG_SOURCE_DIR)/coap_config.h.riot $(PKG_SOURCE_DIR)/coap_config.h
	$(QQ)"$(MAKE)" -C $(PKG_SOURCE_DIR)/src -f $(CURDIR)/Makefile.libcoap

libcoap_oscore:
	$(QQ)"$(MAKE)" -C $(PKG_SOURCE_DIR)/src/oscore -f $(CURDIR)/Makefile.oscore
