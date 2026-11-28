.DEFAULT_GOAL := build
GO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD_DIR := $(CURDIR)/dist
VERSION ?= 0.2.0
LDFLAGS := -s -w

.PHONY: build native test image FORCE
build: $(BUILD_DIR)/linux-amd64/ideonlab-$(SERVICE) $(BUILD_DIR)/linux-arm64/ideonlab-$(SERVICE)

$(BUILD_DIR)/linux-amd64/ideonlab-$(SERVICE): FORCE
	mkdir -p "$(@D)"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$(GO_ROOT)" build -trimpath -ldflags="$(LDFLAGS)" -o "$@" ./$(SERVICE)

$(BUILD_DIR)/linux-arm64/ideonlab-$(SERVICE): FORCE
	mkdir -p "$(@D)"
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go -C "$(GO_ROOT)" build -trimpath -ldflags="$(LDFLAGS)" -o "$@" ./$(SERVICE)

native:
	mkdir -p "$(BUILD_DIR)/native"
	CGO_ENABLED=0 go -C "$(GO_ROOT)" build -trimpath -ldflags="$(LDFLAGS)" -o "$(BUILD_DIR)/native/ideonlab-$(SERVICE)" ./$(SERVICE)

test:
	go -C "$(GO_ROOT)" test ./$(SERVICE)/...

image:
	docker build --build-arg SERVICE=$(SERVICE) -t ideonlab-$(SERVICE):$(VERSION) "$(GO_ROOT)"
