# SPDX-License-Identifier: GPL-2.0-or-later
include $(TOPDIR)/rules.mk

PKG_NAME:=prism-core-zte
PKG_VERSION:=1.0.0
PKG_RELEASE:=4
PKG_LICENSE:=GPL-3.0-or-later
PKG_FILE_DEPENDS:=$(CURDIR)/files

STRIP:=:
RSTRIP:=:

include $(INCLUDE_DIR)/package.mk

define Package/prism-core-mihomo
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Mihomo ARM64 Core with ZTE BTTL SEC & Artix-7 FPGA Offload
  DEPENDS:=@TARGET_zte @(aarch64)
  CONFLICTS:=mihomo
endef

define Package/prism-core-mihomo/description
  Statically linked Linux ARM64 Mihomo proxy core integrating ZTE BTTL SEC
  and ZX279132 Artix-7 XC7A100T FPGA Mode B AEAD hardware acceleration
  (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305).
endef

define Package/prism-core-singbox
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=sing-box ARM64 Slim Core with ZTE BTTL SEC & Artix-7 FPGA Offload
  DEPENDS:=@TARGET_zte @(aarch64)
  CONFLICTS:=sing-box sing-box-tiny
endef

define Package/prism-core-singbox/description
  Statically linked Linux ARM64 sing-box slim proxy core integrating ZTE
  BTTL SEC and ZX279132 Artix-7 XC7A100T FPGA Mode B AEAD hardware
  acceleration (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305).
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	(cd ./files && sha256sum -c SHA256SUMS.txt)
	$(if $(CONFIG_PACKAGE_prism-core-mihomo), \
		gzip -dc ./files/mihomo-linux-arm64.gz > $(PKG_BUILD_DIR)/mihomo && \
		chmod 0755 $(PKG_BUILD_DIR)/mihomo)
	$(if $(CONFIG_PACKAGE_prism-core-singbox), \
		gzip -dc ./files/sing-box-linux-arm64.gz > $(PKG_BUILD_DIR)/sing-box && \
		chmod 0755 $(PKG_BUILD_DIR)/sing-box)
endef

define Package/prism-core-mihomo/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mihomo $(1)/usr/bin/mihomo
endef

define Package/prism-core-singbox/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/sing-box $(1)/usr/bin/sing-box
endef

$(eval $(call BuildPackage,prism-core-mihomo))
$(eval $(call BuildPackage,prism-core-singbox))
