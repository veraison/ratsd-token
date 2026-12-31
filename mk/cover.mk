# Copyright 2023-2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0

ROOT_REPO_DIR :=  $(realpath $(dir $(lastword $(MAKEFILE_LIST)))/..)
GO_TEST_COVERAGE_VERSION = v2.23.0
GO_TEST_COVERAGE = $(ROOT_REPO_DIR)/tools-bin/$(GO_TEST_COVERAGE_VERSION)/go-test-coverage
MODULES ?= .
COVER_PROFILES = $(MODULES:%=%/cover.out)

$(GO_TEST_COVERAGE):
	GOBIN=$(@D) go install github.com/vladopajic/go-test-coverage/v2@$(GO_TEST_COVERAGE_VERSION)

.PHONY: $(COVER_PROFILES)
$(COVER_PROFILES):
	@go test -C $(@D) ./... -coverprofile=$(@F) -covermode=atomic -coverpkg=./... > /dev/null

.PHONY: coverage cover test-cover
coverage cover test-cover: $(GO_TEST_COVERAGE) $(COVER_PROFILES)
	@$(GO_TEST_COVERAGE) --config=$(ROOT_REPO_DIR)/.testcoverage.yml --format=packages-above,packages-below
