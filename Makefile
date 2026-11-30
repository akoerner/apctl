# make setup                 install system packages and Rust (Ubuntu/Debian, Fedora)
# make build                 build release binaries (run as your user)
# sudo make install          install binaries, service, D-Bus and polkit files
#   GROUP_RULE=1             let group "apctl" manage hotspots without a password
#   AUTOSTART=1              start the tray icon on login
#   PREFIX=/usr/local        install prefix
# sudo make uninstall        remove (PURGE=1 also removes profiles)

PREFIX     ?= /usr/local
# rustup's cargo wins over an older distro cargo, even before ~/.cargo/bin is on PATH.
CARGO      ?= $(firstword $(wildcard $(or $(CARGO_HOME),$(HOME)/.cargo)/bin/cargo) cargo)
TARGET_DIR := target/release
BINS       := $(TARGET_DIR)/apctld $(TARGET_DIR)/apctl $(TARGET_DIR)/apctl-gui

INSTALL_FLAGS := $(if $(filter 1,$(GROUP_RULE)),--group-rule) $(if $(filter 1,$(AUTOSTART)),--autostart)

.PHONY: all setup build test lint install uninstall clean

all: build

setup:
	./setup.sh

build:
	$(CARGO) build --release

test:
	$(CARGO) test --workspace

lint:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

# Deliberately does not depend on build: cargo should not run as root.
install:
	@for b in $(BINS); do \
		[ -x $$b ] || { echo "$$b missing: run 'make build' as your user first" >&2; exit 1; }; \
	done
	PREFIX=$(PREFIX) TARGET=$(CURDIR)/$(TARGET_DIR) ./install.sh $(INSTALL_FLAGS)

uninstall:
	PREFIX=$(PREFIX) ./install.sh --uninstall $(if $(filter 1,$(PURGE)),--purge)

clean:
	$(CARGO) clean
