# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0

.DEFAULT_GOAL := test

SHELL := /bin/bash

# GOEXPERIMENT needs to be set for 1.26 but not later.
GO_VERSION := $(shell go env GOVERSION)
ifneq ($(filter go1.26.%,$(GO_VERSION)),)
export GOEXPERIMENT := jsonv2
endif

GOMODS := ./...
include mk/lint.mk

MODULES := . v2
include mk/cover.mk

# golangci-lint can only lint one module per run
.PHONY: lint-v2
lint-v2: $(GOLINT)
	cd v2 && $(GOLINT) $(GOLINT_ARGS) $(GOMODS)

lint-hook-pre: lint-v2

GOTEST_ARGS ?= -v -race

.PHONY: test
test:
	go test $(GOTEST_ARGS) ./...
	go test -C v2 $(GOTEST_ARGS) ./...

.PHONY: presubmit
presubmit:
	@echo
	@echo ">>> Check that the coverage figures are above the thresholds in .testcoverage.yml"
	@echo
	$(MAKE) coverage
	@echo
	@echo ">>> Fix any lint error"
	@echo
	$(MAKE) lint

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * test:       run unit tests of all modules"
	@echo "  * coverage:   check that unit test coverage is above the thresholds in .testcoverage.yml"
	@echo "  * lint:       lint sources of all modules using .golangci.yml"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"
