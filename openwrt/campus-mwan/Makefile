# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

PKG_NAME:=campus-mwan
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=NeolnaX
PKG_LICENSE:=MIT

ifneq ($(wildcard $(INCLUDE_DIR)/rust-package.mk),)
  RUST_PKG_MK:=$(INCLUDE_DIR)/rust-package.mk
else
  PKG_BUILD_DEPENDS:=rust/host
  RUST_PKG_MK:=$(TOPDIR)/feeds/packages/lang/rust/rust-package.mk
endif
PKG_BUILD_PARALLEL:=1

# Keep eBPF ELF relocatable maps/symbols intact for Aya loader; strip mwan-core via Cargo.
RSTRIP:=:
STRIP:=:

MWAN_SRC_DIR:=$(abspath $(CURDIR)/../..)

include $(INCLUDE_DIR)/package.mk
include $(RUST_PKG_MK)

ifneq ($(wildcard $(INCLUDE_DIR)/rust-package.mk),)
  # Local workspace source (no pre-generated vendor tarball): allow Cargo crate fetch
  CARGO_PKG_ARGS:=$(if $(filter 1,$(strip $(RUST_PKG_LOCKED))),--locked)
endif

CARGO_PKG_CONFIG_VARS += CARGO_PROFILE_RELEASE_STRIP=symbols

define Package/campus-mwan
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Rust + Aya eBPF clsact Multi-WAN Policy Router
  URL:=https://github.com/NeolnaX/campus-mwan
  DEPENDS:=$(or $(RUST_PKG_DEPENDS),$(RUST_ARCH_DEPENDS)) +kmod-sched-core +kmod-sched-bpf +ip-full
endef

define Package/campus-mwan/description
  Standalone Rust + Aya eBPF clsact (SchedClassifier) Multi-WAN replacement
  for OpenWrt mwan3. Provides per-packet failover, weighted load balancing,
  lowest-RTT routing, LRU session stickiness, LPM CIDR & per-client overrides,
  SO_BINDTODEVICE multi-protocol health probing (TCP/ICMP/HTTP), automatic
  per-WAN routing table / fwmark rule management, and non-overlapping skb->mark
  coexistence with ua2f-rs and campus-qos.
endef

define Package/campus-mwan/conffiles
/etc/config/campusmwan
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(MWAN_SRC_DIR)/Cargo.toml $(MWAN_SRC_DIR)/Cargo.lock $(PKG_BUILD_DIR)/
	$(CP) $(MWAN_SRC_DIR)/mwan-common $(MWAN_SRC_DIR)/mwan-core $(MWAN_SRC_DIR)/xtask $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(call Build/Compile/Cargo,mwan-core,)
endef

define Package/campus-mwan/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib/campus-mwan $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/mwan-core $(1)/usr/bin/mwan-core
	$(INSTALL_DATA) ./files/mwan-ebpf $(1)/usr/lib/campus-mwan/mwan-ebpf
	$(INSTALL_CONF) ./files/campusmwan.config $(1)/etc/config/campusmwan
	$(INSTALL_BIN) ./files/campusmwan.init $(1)/etc/init.d/campusmwan
	$(INSTALL_BIN) ./files/campusmwan.hotplug $(1)/etc/hotplug.d/iface/75-campusmwan
endef

$(eval $(call BuildPackage,campus-mwan))
