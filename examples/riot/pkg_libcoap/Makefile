PKG_NAME=libcoap
PKG_URL=https://github.com/obgm/libcoap
# develop branch as of 20th December 2026
PKG_VERSION=c19e3f39d32f081359579d93508be7f2ce85239c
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
