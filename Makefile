.PHONY: help start tools regendb resetdb db-schema postgres-reset
.PHONY: smoketest generate check all test check-js check-go
.PHONY: cy-wide cy-mobile cy-wide-prod cy-mobile-prod cypress postgres
.PHONY: config.json.bak jest new-migration cy-wide-prod-run cy-mobile-prod-run
.PHONY: goalert-container demo-container release reset-integration vscode upgrade-js playwright-ui
.PHONY: timezone/zones.txt timezone/aliases.txt
.SUFFIXES:

default: bin/goalert

override migration_quote = '$(subst ','"'"',$(1))'
SIZE := 1
PROD_CY_PROC = Procfile.cypress.prod
ifeq ($(CI), 1)
PROD_CY_PROC = Procfile.cypress.ci
endif

# An assignment to Make's goal list can hide an actual start/reset request.
ifneq (,$(filter-out default undefined,$(origin MAKECMDGOALS)))
$(error Invalid automatic migration input)
endif

# Explicit goals take precedence. With none, Make may also apply a
# .DEFAULT_GOAL assignment from its option variables after reading this
# file. Include those selections before Make can regenerate anything.
override migration_goals := $(MAKECMDGOALS)
ifeq (,$(migration_goals))
# A deferred reference can change the target after the check.
ifneq (,$(findstring $$,$(value .DEFAULT_GOAL)))
$(error Invalid automatic migration input)
endif
override migration_goals := $(notdir $(.DEFAULT_GOAL))
override migration_flags := $(value MAKEFLAGS) $(value GNUMAKEFLAGS)
ifneq (,$(strip $(migration_flags)))
override migration_default := $(shell exec bash devtools/scripts/check-migration.sh --default $(call migration_quote,$(value GNUMAKEFLAGS)) $(call migration_quote,$(value MAKEFLAGS)))
ifneq (ok,$(firstword $(migration_default)))
$(error Invalid automatic migration input)
endif
ifneq (,$(word 2,$(migration_default)))
override migration_goals := $(notdir $(wordlist 2,$(words $(migration_default)),$(migration_default)))
endif
endif
endif
# Naming the special target directly schedules all its prerequisites.
ifneq (,$(filter .PHONY,$(migration_goals)))
override migration_goals += start test-all
endif

# Validate before parsing generated rules (which can update .gitrev), any
# parallel prerequisite, backup, service startup or recursive reset.
ifneq (,$(filter build-env-test-all start start-prod start-swo reset-swo reset-integration start-integration db-schema regendb resetdb config.json.bak postgres postgres-reset cypress cy-% playwright-% check-test-input test-all test-integration,$(migration_goals)))
ifneq (undefined,$(origin GOALERT_DOWN))
$(error Invalid automatic migration input)
endif
ifneq (undefined,$(origin GOALERT_UP))
$(error Automatic migration does not accept a target)
endif
# A parse-time shell need not inherit command-line variables. Pass the
# literal selection separately, without expanding it as Make or shell code.
override migration_checks := $(filter shell-export,$(.FEATURES))
ifneq (undefined,$(origin GOALERT_API_ONLY))
override export GOALERT_API_ONLY := $(value GOALERT_API_ONLY)
override migration_checks += explicit-mode -check-api-only=$(call migration_quote,$(GOALERT_API_ONLY))
endif
# Separate original declarations from the lists GNU Make will actually
# propagate. Inherited options can already have set the initial mode.
ifneq (,$(findstring GOALERT_API_ONLY,$(value MAKEOVERRIDES) $(value GNUMAKEFLAGS) $(value MAKEFLAGS)))
override migration_checks += --effective $(call migration_quote,$(value GNUMAKEFLAGS)) $(call migration_quote,$(value MAKEFLAGS)) $(call migration_quote,$(value MAKEOVERRIDES))
endif
ifneq (,$(filter start-swo,$(migration_goals)))
# Constrain the check only. Do not change the roles of the other processes.
override migration_checks += -check-api-only=true
endif
ifneq (,$(filter start start-prod,$(migration_goals)))
override migration_checks += -check-procfile=Procfile.local
endif
ifneq (,$(filter cy-wide-prod% cy-mobile-prod% check-test-input test-integration test-all,$(migration_goals)))
override PROD_CY_PROC := $(value PROD_CY_PROC)
override migration_checks += production -check-procfile=$(call migration_quote,$(PROD_CY_PROC))
# Freeze the exact input to both the check and the recursive recipes.
override cy_flags := $(call migration_quote,$(value MFLAGS))
override migration_checks += --cy-flags $(cy_flags)
override cy_make = bash devtools/scripts/check-migration.sh --recursive $(cy_flags)
endif
# A user-selected scale must stay one numeric argument all the way
# through a possible recursive postgres -> regendb.
ifneq (,$(filter regendb postgres postgres-reset start start-swo reset-swo start-integration reset-integration playwright-% check-test-input test-integration test-all,$(migration_goals)))
ifneq (1,$(value SIZE))
override SIZE := $(value SIZE)
ifneq (ok,$(shell go tool resetdb -check -mult=$(call migration_quote,$(SIZE)) && printf ok))
$(error Invalid resetdb scale)
endif
endif
endif
ifneq (ok,$(shell exec bash devtools/scripts/check-migration.sh $(migration_checks)))
$(error Invalid automatic migration input)
endif
endif

# The CI launcher checks the same test-all selections before it starts
# PostgreSQL. In check-only mode even generated rules stay out of scope.
.PHONY: check-test-input
check-test-input: ;

ifneq ($(strip $(migration_goals)),check-test-input)
include Makefile.binaries.mk
endif

CFGPARAMS = devtools/configparams/*.go
DB_URL = postgres://goalert@localhost:5432/goalert
INT_DB = goalert_integration
INT_DB_URL = $(shell go tool db-url-set-db "$(DB_URL)" "$(INT_DB)")

SWO_DB_MAIN = goalert_swo_main
SWO_DB_NEXT = goalert_swo_next
SWO_DB_URL_MAIN = $(shell go tool db-url-set-db "$(DB_URL)" "$(SWO_DB_MAIN)")
SWO_DB_URL_NEXT = $(shell go tool db-url-set-db "$(DB_URL)" "$(SWO_DB_NEXT)")

LOG_DIR=
GOPATH:=$(shell go env GOPATH)
PG_VERSION ?= 17

# tools
SQLC=CGO_ENABLED=1 go tool sqlc
PSQL=go tool psql-lite
PGDUMP=go tool pgdump-lite
MIGRATE=go tool goalert-migrate
WAITFOR=go tool waitfor
GENCERT=go run ./cmd/goalert gen-cert
PROTOC=PATH="$(BIN_DIR)/tools" protoc

# add all files except those under web/src/build and web/src/cypress
NODE_DEPS=.gitrev $(shell find web/src -path web/src/build -prune -o -path web/src/cypress -prune -o -type f -print) node_modules

# Use sha256sum on linux and shasum -a 256 on mac
SHA_CMD := $(shell if [ -x "$(shell command -v sha256sum 2>/dev/null)" ]; then echo "sha256sum"; else echo "shasum -a 256"; fi)

export CY_ACTION = open
export CY_BROWSER = chrome

export CGO_ENABLED = 0
export PATH := $(PWD)/bin:$(PWD)/bin/tools:$(PATH)
export GOOS = $(shell go env GOOS)
export GOALERT_DB_URL_NEXT = $(DB_URL_NEXT)


PUBLIC_URL := http://localhost:3030$(HTTP_PREFIX)
export GOALERT_PUBLIC_URL := $(PUBLIC_URL)

# used to enable experimental features, use `goalert --list-experimental` to see available features or check the expflag package
EXPERIMENTAL ?=
export GOALERT_EXPERIMENTAL ?= $(EXPERIMENTAL)

ifeq ($(PUSH), 1)
PUSH_FLAG=--push
endif

CONTAINER_TOOL ?= docker

all: test

.PHONY: check_arch
check_arch:
	./devtools/scripts/arch-check.sh

release: container-demo container-goalert bin/goalert-linux-amd64.tgz bin/goalert-linux-arm.tgz bin/goalert-linux-arm64.tgz bin/goalert-darwin-amd64.tgz bin/goalert-windows-amd64.zip ## Build all release artifacts

Makefile.binaries.mk: devtools/genmake/*
	go tool genmake >$@

$(BIN_DIR)/tools/protoc-gen-go $(BIN_DIR)/tools/protoc-gen-go-grpc $(BIN_DIR)/tools/pgmocktime: go.mod
	mkdir -p $(BIN_DIR)/tools
	GOBIN=$(abspath $(BIN_DIR))/tools go install tool
	touch "$@"

$(BIN_DIR)/tools/k6: k6.version
	go tool gettool -t k6 -v $(shell cat k6.version) -o $@

$(BIN_DIR)/tools/golangci-lint: golangci-lint.version
	go tool gettool -t golangci-lint -v $(shell cat golangci-lint.version) -o $@

$(BIN_DIR)/tools/protoc: protoc.version
	go tool gettool -t protoc -v $(shell cat protoc.version) -o $@


$(BIN_DIR)/tools/mailpit: mailpit.version
	go tool gettool -t mailpit -v $(shell cat mailpit.version) -o $@

$(BIN_DIR)/tools/bun: bun.version
	go tool gettool -t bun -v $(shell cat bun.version) -o $@

bun.lock: $(BIN_DIR)/tools/bun
	$(BIN_DIR)/tools/bun install
	touch "$@"

node_modules: $(BIN_DIR)/tools/bun package.json bun.lock
	$(BIN_DIR)/tools/bun install
	touch "$@"

$(BIN_DIR)/tools/prometheus: prometheus.version
	go tool gettool -t prometheus -v $(shell cat prometheus.version) -o $@

.PHONY: grpc-certs
grpc-certs: system.ca.pem system.ca.key plugin.ca.pem plugin.ca.key goalert-server.pem goalert-server.ca.pem goalert-server.key goalert-client.pem goalert-client.key goalert-client.ca.pem ## Generate gRPC certificates
	@echo "gRPC certificates generated"

system.ca.pem system.ca.key plugin.ca.pem plugin.ca.key:
	$(GENCERT) ca

goalert-server.pem goalert-server.ca.pem goalert-server.key: system.ca.pem system.ca.key plugin.ca.pem
	$(GENCERT) server

goalert-client.pem goalert-client.key goalert-client.ca.pem: system.ca.pem plugin.ca.key plugin.ca.pem
	$(GENCERT) client

cypress: bin/goalert.cover $(NODE_DEPS) web/src/schema.d.ts $(BIN_DIR)/tools/pgmocktime $(BIN_DIR)/build/integration/cypress/plugins/index.js node_modules
	$(BIN_DIR)/tools/bun run cypress install

cy-wide: cypress ## Start cypress tests in desktop mode with dev build in UI mode
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) CONTAINER_TOOL=$(call migration_quote,$(CONTAINER_TOOL)) PG_VERSION=$(call migration_quote,$(PG_VERSION)) CYPRESS_viewportWidth=1440 CYPRESS_viewportHeight=900 go tool runproc -f Procfile.cypress
cy-mobile: cypress ## Start cypress tests in mobile mode with dev build in UI mode
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) CONTAINER_TOOL=$(call migration_quote,$(CONTAINER_TOOL)) PG_VERSION=$(call migration_quote,$(PG_VERSION)) CYPRESS_viewportWidth=375 CYPRESS_viewportHeight=667 go tool runproc -f Procfile.cypress
cy-wide-prod: web/src/build/static/app.js cypress ## Start cypress tests in desktop mode with production build in UI mode
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) CONTAINER_TOOL=$(call migration_quote,$(CONTAINER_TOOL)) PG_VERSION=$(call migration_quote,$(PG_VERSION)) CYPRESS_viewportWidth=1440 CYPRESS_viewportHeight=900 CY_ACTION=$(call migration_quote,$(CY_ACTION)) go tool runproc -f $(call migration_quote,$(PROD_CY_PROC))
cy-mobile-prod: web/src/build/static/app.js cypress ## Start cypress tests in mobile mode with production build in UI mode
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) CONTAINER_TOOL=$(call migration_quote,$(CONTAINER_TOOL)) PG_VERSION=$(call migration_quote,$(PG_VERSION)) CYPRESS_viewportWidth=375 CYPRESS_viewportHeight=667 CY_ACTION=$(call migration_quote,$(CY_ACTION)) go tool runproc -f $(call migration_quote,$(PROD_CY_PROC))
# Recursive Make propagates its options itself. Never splice MFLAGS into
# a recipe as shell words (which could introduce new targets or settings).
cy-wide-prod-run: web/src/build/static/app.js cypress ## Start cypress tests in desktop mode with production build in headless mode
	rm -rf test/coverage/integration/cypress-wide
	mkdir -p test/coverage/integration/cypress-wide
	GOCOVERDIR=test/coverage/integration/cypress-wide $(cy_make) $(MAKE) cy-wide-prod CY_ACTION=run CONTAINER_TOOL=$(call migration_quote,$(CONTAINER_TOOL)) PG_VERSION=$(call migration_quote,$(PG_VERSION)) BUNDLE=1 GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION))
cy-mobile-prod-run: web/src/build/static/app.js cypress ## Start cypress tests in mobile mode with production build in headless mode
	rm -rf test/coverage/integration/cypress-mobile
	mkdir -p test/coverage/integration/cypress-mobile
	GOCOVERDIR=test/coverage/integration/cypress-mobile $(cy_make) $(MAKE) cy-mobile-prod CY_ACTION=run CONTAINER_TOOL=$(call migration_quote,$(CONTAINER_TOOL)) PG_VERSION=$(call migration_quote,$(PG_VERSION)) BUNDLE=1 GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION))

swo/swodb/queries.sql.go: sqlc.yaml swo/*/*.sql migrate/migrations/*.sql */queries.sql */*/queries.sql migrate/schema.sql
	$(SQLC) generate

.PHONY: build-env-test-all
build-env-test-all: ## Build the test environment and run all tests
	docker build -t goalert-env-test devtools/ci/dockerfiles/build-env
	mkdir -p bin/container/bin bin/container/ui-build bin/container/cypress bin/container/node_modules bin/container/storybook bin/container/coverage bin/container/cache bin/container/bun-cache bin/container/go-cache bin/container/smoke-db-dump
	docker run -it --rm \
		-e GOALERT_API_ONLY \
		-e PG_VERSION=$(call migration_quote,$(PG_VERSION)) \
		-e IGNORE_CHANGES=$(IGNORE_CHANGES) \
		-v $(PWD):/goalert \
		-v $(PWD)/bin/container/bin:/goalert/bin \
		-v $(PWD)/bin/container/ui-build:/goalert/web/src/build/static \
		-v $(PWD)/bin/container/cypress:/goalert/cypress \
		-v $(PWD)/bin/container/node_modules:/goalert/node_modules \
		-v $(PWD)/bin/container/storybook:/goalert/storybook-static \
		-v $(PWD)/bin/container/coverage:/goalert/test/coverage \
		-v $(PWD)/bin/container/cache:/home/user/.cache \
		-v $(PWD)/bin/container/bun-cache:/home/user/.bun \
		-v $(PWD)/bin/container/go-cache:/go/pkg/mod \
		-v $(PWD)/bin/container/smoke-db-dump:/goalert/test/smoke/smoketest_db_dump \
		-w /goalert \
		goalert-env-test \
		/goalert/devtools/ci/tasks/scripts/build-all.sh

.PHONY: sqlc
sqlc:
	$(SQLC) generate

web/src/schema.d.ts: graphql2/schema.graphql graphql2/graph/*.graphqls web/src/genschema.go
	go generate ./web/src

help: ## Show all valid options
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m\033[0m\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

start: check_arch bin/goalert $(NODE_DEPS) web/src/schema.d.ts $(BIN_DIR)/tools/prometheus $(BIN_DIR)/tools/mailpit ## Start the developer version of the application
	$(WAITFOR) -timeout 1s  "$(DB_URL)" || make postgres
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) GOALERT_STRICT_EXPERIMENTAL=1 go tool runproc -f Procfile -l Procfile.local

start-prod: web/src/build/static/app.js $(BIN_DIR)/tools/prometheus $(BIN_DIR)/tools/mailpit ## Start the production version of the application
	# force rebuild to ensure build-flags are set
	touch cmd/goalert/main.go
	$(MAKE) bin/goalert BUNDLE=1
	go tool runproc -f Procfile.prod -l Procfile.local

reset-swo: bin/goalert
	$(WAITFOR) -timeout 1s  "$(DB_URL)" || make postgres
	./bin/goalert migrate --db-url=postgres://goalert@localhost/goalert
	$(PSQL) -d postgres://goalert@localhost -c "update switchover_state set current_state = 'idle'; truncate table switchover_log; drop database if exists goalert2; create database goalert2;"
	./bin/goalert migrate --db-url=postgres://goalert@localhost/goalert2
start-swo: reset-swo bin/goalert bin/runproc $(NODE_DEPS) web/src/schema.d.ts $(BIN_DIR)/tools/prometheus $(BIN_DIR)/tools/mailpit ## Start the developer version of the application in switchover mode (SWO)
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) ./bin/runproc -f Procfile.swo -l Procfile.local

reset-integration: bin/goalert.cover
	rm -rf test/coverage/integration/reset
	mkdir -p test/coverage/integration/reset
	$(WAITFOR) -timeout 1s  "$(DB_URL)" || make postgres
	$(PSQL) -d "$(DB_URL)" -c 'DROP DATABASE IF EXISTS $(INT_DB); CREATE DATABASE $(INT_DB);'
	$(PSQL) -d "$(DB_URL)" -c 'DROP DATABASE IF EXISTS $(SWO_DB_MAIN); CREATE DATABASE $(SWO_DB_MAIN);'
	$(PSQL) -d "$(DB_URL)" -c 'DROP DATABASE IF EXISTS $(SWO_DB_NEXT); CREATE DATABASE $(SWO_DB_NEXT);'
	go tool resetdb -with-rand-data -admin-id=00000000-0000-0000-0000-000000000001 -db-url "$(SWO_DB_URL_MAIN)" -admin-db-url "$(DB_URL)" -mult 0.1
	./bin/goalert.cover add-user --user-id=00000000-0000-0000-0000-000000000001 --user admin --pass admin123 "--db-url=$(SWO_DB_URL_MAIN)"
	GOCOVERDIR=test/coverage/integration/reset ./bin/goalert.cover --log-errors-only --db-url "$(INT_DB_URL)" migrate
	$(PSQL) -d "$(INT_DB_URL)" -c "insert into users (id, role, name) values ('00000000-0000-0000-0000-000000000001', 'admin', 'Admin McIntegrationFace'),('00000000-0000-0000-0000-000000000002', 'user', 'User McIntegrationFace');"
	GOCOVERDIR=test/coverage/integration/reset ./bin/goalert.cover add-user --db-url "$(INT_DB_URL)" --user-id=00000000-0000-0000-0000-000000000001 --user admin --pass admin123
	GOCOVERDIR=test/coverage/integration/reset ./bin/goalert.cover add-user --db-url "$(INT_DB_URL)" --user-id=00000000-0000-0000-0000-000000000002 --user user --pass user1234
	cat test/integration/setup/goalert-config.json | GOCOVERDIR=test/coverage/integration/reset ./bin/goalert.cover set-config --allow-empty-data-encryption-key --db-url "$(INT_DB_URL)"
	rm -f *.session.json

start-integration: web/src/build/static/app.js bin/goalert bin/runproc bin/procwrap $(BIN_DIR)/tools/prometheus $(BIN_DIR)/tools/mailpit reset-integration
	GOALERT_DB_URL="$(INT_DB_URL)" ./bin/runproc -f Procfile.integration

jest: $(NODE_DEPS)
	node ./node_modules/jest/bin/jest.js $(JEST_ARGS)

test: $(NODE_DEPS) jest $(BIN_DIR)/tools/mailpit ## Run all unit tests
	rm -rf $(PWD)/test/coverage/unit
	mkdir -p $(PWD)/test/coverage/unit
	go test -coverpkg=./... -short ./... -args -test.gocoverdir=$(PWD)/test/coverage/unit

check: check-go check-js ## Run all lint checks
	./devtools/ci/tasks/scripts/codecheck.sh

check-js: generate $(NODE_DEPS)
	$(BIN_DIR)/tools/bun -b run fmt
	$(BIN_DIR)/tools/bun -b run lint
	$(BIN_DIR)/tools/bun -b run check

check-go: generate $(BIN_DIR)/tools/golangci-lint
	@go mod tidy
	# go tool ordermigrations -check
	$(BIN_DIR)/tools/golangci-lint run

graphql2/mapconfig.go: $(CFGPARAMS) config/config.go graphql2/generated.go devtools/configparams/*
	(cd ./graphql2 && go tool configparams -out mapconfig.go && go tool goimports -w ./mapconfig.go) || go generate ./graphql2

graphql2/maplimit.go: $(CFGPARAMS) limit/id.go graphql2/generated.go devtools/limitapigen/*
	(cd ./graphql2 && go tool limitapigen -out maplimit.go && go tool goimports -w ./maplimit.go) || go generate ./graphql2

graphql2/generated.go: graphql2/schema.graphql graphql2/gqlgen.yml go.mod graphql2/graph/*.graphqls
	go generate ./graphql2

pkg/sysapi/sysapi_grpc.pb.go: pkg/sysapi/sysapi.proto $(BIN_DIR)/tools/protoc-gen-go-grpc $(BIN_DIR)/tools/protoc
	$(PROTOC) --go-grpc_out=. --go-grpc_opt=paths=source_relative pkg/sysapi/sysapi.proto
pkg/sysapi/sysapi.pb.go: pkg/sysapi/sysapi.proto $(BIN_DIR)/tools/protoc-gen-go $(BIN_DIR)/tools/protoc
	$(PROTOC) --go_out=. --go_opt=paths=source_relative pkg/sysapi/sysapi.proto

generate: $(NODE_DEPS) pkg/sysapi/sysapi.pb.go pkg/sysapi/sysapi_grpc.pb.go
	$(SQLC) generate
	go generate ./...

.PHONY: self-test
self-test:
	$(MAKE) bin/goalert BUNDLE=1
	./bin/goalert self-test --offline

test-all: test-unit test-components test-smoke test-integration
test-integration: playwright-run cy-wide-prod-run cy-mobile-prod-run
test-smoke: smoketest
test-unit: test

test-components:  $(NODE_DEPS)
	$(BIN_DIR)/tools/bun run -b build-storybook --test --quiet 2>/dev/null
	$(BIN_DIR)/tools/bun run -b playwright install chromium
	$(BIN_DIR)/tools/bun run concurrently -k -s first -n "SB,TEST" -c "magenta,blue" \
		"$(BIN_DIR)/tools/bun run -b serve -l tcp://127.0.0.1:6008 -L storybook-static" \
		"$(WAITFOR) tcp://localhost:6008 && $(BIN_DIR)/tools/bun run test-storybook --ci --url http://127.0.0.1:6008 --maxWorkers 2"

storybook: $(NODE_DEPS) # Start the Storybook UI
	$(BIN_DIR)/tools/bun -b run storybook

playwright-run: $(NODE_DEPS) web/src/build/static/app.js bin/goalert.cover web/src/schema.d.ts $(BIN_DIR)/tools/prometheus $(BIN_DIR)/tools/mailpit reset-integration ## Start playwright tests in headless mode
	rm -rf test/coverage/integration/playwright
	mkdir -p test/coverage/integration/playwright
	$(BIN_DIR)/tools/bun run playwright install chromium
	GOCOVERDIR=test/coverage/integration/playwright $(BIN_DIR)/tools/bun run playwright test

playwright-ui: $(NODE_DEPS) web/src/build/static/app.js bin/goalert web/src/schema.d.ts $(BIN_DIR)/tools/prometheus reset-integration $(BIN_DIR)/tools/mailpit ## Start the Playwright UI
	$(BIN_DIR)/tools/bun run playwright install chromium
	$(BIN_DIR)/tools/bun run playwright test --ui

PGTEST_SUITE ?= smoke

smoketest:
	GOENV=off GOFLAGS= GOWORK=off go run -buildvcs=false ./devtools/pgtest/cmd/pgtest -pg-bin "$(PGTEST_PG_BIN)" -mailpit "$(PGTEST_MAILPIT)" -suite "$(PGTEST_SUITE)" -run "$(PGTEST_RUN)" -receipt "$(PGTEST_RECEIPT)"

test-migrations:
	GOENV=off GOFLAGS= GOWORK=off go run -buildvcs=false ./devtools/pgtest/cmd/pgtest -pg-bin "$(PGTEST_PG_BIN)" -mailpit "$(PGTEST_MAILPIT)" -suite legacy-smoke -run TestFullMigrationCampaign -receipt "$(PGTEST_RECEIPT)"

db-schema:
	$(SQLC) generate -f devtools/pgdump-lite/sqlc.yaml # always run
	$(PSQL) -d "$(DB_URL)" -c 'DROP DATABASE IF EXISTS mk_dump_schema; CREATE DATABASE mk_dump_schema;'
	$(MIGRATE) --db-url "$(dir $(DB_URL))mk_dump_schema" up
	echo '-- This file is auto-generated by "make db-schema"; DO NOT EDIT' > migrate/schema.sql
	echo "-- DATA=$(shell $(SHA_CMD) migrate/migrations/* | sort | $(SHA_CMD))" >> migrate/schema.sql
	echo "-- DISK=$(shell ls migrate/migrations | sort | $(SHA_CMD))" >> migrate/schema.sql
	echo "-- PSQL=$$($(PSQL) -d '$(dir $(DB_URL))mk_dump_schema' -c 'select id from gorp_migrations order by id' | sort | $(SHA_CMD))" >> migrate/schema.sql
	$(PGDUMP) -d "$(dir $(DB_URL))mk_dump_schema" -s >> migrate/schema.sql
	$(PSQL) -d "$(DB_URL)" -c 'DROP DATABASE IF EXISTS mk_dump_schema;'


web/src/build/static/explore.js: web/src/build/static/app.js
web/src/build/static/app.js: $(NODE_DEPS)
	rm -rf web/src/build/static/*
	mkdir -p web/src/build/static
	cp -f web/src/app/public/icons/favicon-* web/src/app/public/logos/lightmode_* web/src/app/public/logos/darkmode_* web/src/build/static/
	# used for email templates
	cp web/src/app/public/logos/goalert-alt-logo.png web/src/build/static/
	GOALERT_VERSION=$(call migration_quote,$(GIT_VERSION)) $(BIN_DIR)/tools/bun run esbuild --prod
	touch "$@"

notification/desttype_string.go: notification/desttype.go
	go generate ./notification
notification/type_string.go: notice/notice.go
	go generate ./notice

config.json.bak: bin/goalert
	bin/goalert get-config "--db-url=$(DB_URL)" 2>/dev/null >config.json.new || rm config.json.new
	(test -s config.json.new && test "`cat config.json.new`" != "{}" && mv config.json.new config.json.bak || rm -f config.json.new)

postgres-reset:
	$(CONTAINER_TOOL) rm -f goalert-postgres || true
	$(MAKE) postgres PG_VERSION=$(call migration_quote,$(PG_VERSION))

postgres:
	($(CONTAINER_TOOL) run -d \
		--restart=always \
		-e POSTGRES_USER=goalert \
		-e POSTGRES_HOST_AUTH_METHOD=trust \
		--name goalert-postgres \
		--shm-size 1g \
		-p 5432:5432 \
		docker.io/library/postgres:$(PG_VERSION)-alpine postgres -N 500 && $(WAITFOR) "$(DB_URL)" && make regendb) || ($(CONTAINER_TOOL) start goalert-postgres && $(WAITFOR) "$(DB_URL)")

regendb: bin/goalert config.json.bak ## Reset the database and fill it with random data
	go tool resetdb -with-rand-data -admin-id=00000000-0000-0000-0000-000000000001 -mult=$(call migration_quote,$(SIZE))
	test -f config.json.bak && bin/goalert set-config --allow-empty-data-encryption-key "--db-url=$(DB_URL)" <config.json.bak || true
	bin/goalert add-user --user-id=00000000-0000-0000-0000-000000000001 --user admin --pass admin123 "--db-url=$(DB_URL)"

resetdb: config.json.bak ## Recreate the database leaving it empty (no migrations)
	go tool resetdb --no-migrate

clean: ## Clean up build artifacts
	chmod +w -f -R bin || true
	rm -rf bin node_modules web/src/node_modules .pnp.cjs .pnp.loader.mjs web/src/build/static .yarn storybook-static

new-migration:
	@test "$(NAME)" != "" || (echo "NAME is required" && false)
	@test ! -f migrate/migrations/*-$(NAME).sql || (echo "Migration already exists with the name $(NAME)." && false)
	@printf "%s\n\n" "-- +migrate Up" >migrate/migrations/$(shell date +%Y%m%d%H%M%S)-$(NAME).sql
	@echo "Created: migrate/migrations/$(shell date +%Y%m%d%H%M%S)-$(NAME).sql"

vscode:
	echo "make vscode is no longer necessary since the migration to bun"

test/coverage/total.out: test/coverage/integration/*/* test/coverage/*/* Makefile
	rm -rf test/coverage/total
	mkdir -p test/coverage/total
	go tool covdata merge -i test/coverage/integration/cypress-wide,test/coverage/integration/cypress-mobile,test/coverage/integration/playwright,test/coverage/integration/reset,test/coverage/smoke,test/coverage/unit -pcombine -o test/coverage/total

	go tool covdata textfmt -i test/coverage/total -o test/coverage/total.out.tmp
	cat test/coverage/total.out.tmp | grep -v ^github.com/target/goalert/graphql2/generated.go | grep -v ^github.com/target/goalert/graphql2/mapconfig.go | grep -v ^github.com/target/goalert/graphql2/maplimit.go | grep -v ^github.com/target/goalert/pkg/sysapi/sysapi_grpc.pb.go | grep -v ^github.com/target/goalert/pkg/sysapi/sysapi.pb.go | grep -v ^github.com/target/goalert/graphql2/models_gen.go | grep -v ^github.com/target/goalert/gadb | grep -v ^github.com/target/goalert/swo/swodb | grep -v ^github.com/target/goalert/devtools >test/coverage/total.out

test/coverage/report.txt: test/coverage/total.out
	go tool cover -func=test/coverage/total.out | tee test/coverage/report.txt

timezone/zones.txt: # generate a list of all canonical zones
	grep -v '^#' /usr/share/zoneinfo/zone.tab | awk '{print $$3}' >>$@.tmp
# add all non-symlink posix Etc/ zones
	find /usr/share/zoneinfo/Etc -type f ! -type l -exec basename {} \; | awk '{print "Etc/"$$0}' >>$@.tmp
	echo "# This file is auto-generated by 'make timezone/zones.txt'; DO NOT EDIT" >$@
	cat $@.tmp | sort >>$@
	rm $@.tmp

timezone/aliases.txt: # generate a list of ALIAS=ZONE
	find /usr/share/zoneinfo/posix -type l -exec sh -c 'echo "{}=`readlink -e {}`"' \; | sed s@/usr/share/zoneinfo/posix/@@g | grep -v localtime | grep -v posixrules >$@.tmp
	find /usr/share/zoneinfo/posix -maxdepth 1 -type f ! -type l -exec sh -c 'echo "{}={}"' \; | sed s@/usr/share/zoneinfo/posix/@@g >>$@.tmp
	echo "# This file is auto-generated by 'make timezone/aliases.txt'; DO NOT EDIT" >$@
	cat $@.tmp | sort >>$@
	rm $@.tmp
