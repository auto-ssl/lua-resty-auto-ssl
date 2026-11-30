ROOT_DIR:=$(shell dirname $(realpath $(lastword $(MAKEFILE_LIST))))
BUILD_DIR?=$(ROOT_DIR)/build

# v0.7.2: older revisions expect the certificate URL in the finalize response,
# while Let's Encrypt now finalizes asynchronously ("processing") and needs polling.
DEHYDRATED_VERSION:=fcca67b53c199d00463f3bc1a010c0a332d948f2
LUA_RESTY_SHELL_VERSION:=955243d70506c21e7cc29f61d745d1a8a718994f
SOCKPROC_VERSION:=92aba736027bb5d96e190b71555857ac5bb6b2be

RUNTIME_DEPENDENCIES:=bash cc curl cut date diff grep install make mkdir mktemp openssl sed tar

.PHONY: \
	all \
	check-dependencies \
	install \
	install-test-deps \
	lint \
	test \
	release

all: \
	check-dependencies \
	$(BUILD_DIR)/stamp-dehydrated-2-$(DEHYDRATED_VERSION) \
	$(BUILD_DIR)/stamp-lua-resty-shell-$(LUA_RESTY_SHELL_VERSION) \
	$(BUILD_DIR)/stamp-sockproc-2-$(SOCKPROC_VERSION)

check-dependencies:
	$(foreach bin,$(RUNTIME_DEPENDENCIES),\
		$(if $(shell command -v $(bin) 2> /dev/null),,$(error `$(bin)` was not found in PATH. Please install `$(bin)` first)))

install: check-dependencies all
	install -d $(INST_LUADIR)/resty/auto-ssl
	install -m 644 lib/resty/auto-ssl.lua $(INST_LUADIR)/resty/auto-ssl.lua
	install -m 644 lib/resty/auto-ssl/init_master.lua $(INST_LUADIR)/resty/auto-ssl/init_master.lua
	install -m 644 lib/resty/auto-ssl/init_worker.lua $(INST_LUADIR)/resty/auto-ssl/init_worker.lua
	install -d $(INST_LUADIR)/resty/auto-ssl/jobs
	install -d $(INST_LUADIR)/resty/auto-ssl/json_adapters
	install -m 644 lib/resty/auto-ssl/json_adapters/cjson.lua $(INST_LUADIR)/resty/auto-ssl/json_adapters/cjson.lua
	install -m 644 lib/resty/auto-ssl/json_adapters/dkjson.lua $(INST_LUADIR)/resty/auto-ssl/json_adapters/dkjson.lua
	install -m 644 lib/resty/auto-ssl/jobs/renewal.lua $(INST_LUADIR)/resty/auto-ssl/jobs/renewal.lua
	install -d $(INST_LUADIR)/resty/auto-ssl/servers
	install -m 644 lib/resty/auto-ssl/servers/challenge.lua $(INST_LUADIR)/resty/auto-ssl/servers/challenge.lua
	install -m 644 lib/resty/auto-ssl/servers/hook.lua $(INST_LUADIR)/resty/auto-ssl/servers/hook.lua
	install -m 644 lib/resty/auto-ssl/ssl_certificate.lua $(INST_LUADIR)/resty/auto-ssl/ssl_certificate.lua
	install -d $(INST_LUADIR)/resty/auto-ssl/ssl_providers
	install -m 644 lib/resty/auto-ssl/ssl_providers/lets_encrypt.lua $(INST_LUADIR)/resty/auto-ssl/ssl_providers/lets_encrypt.lua
	install -m 644 lib/resty/auto-ssl/storage.lua $(INST_LUADIR)/resty/auto-ssl/storage.lua
	install -d $(INST_LUADIR)/resty/auto-ssl/storage_adapters
	install -m 644 lib/resty/auto-ssl/storage_adapters/file.lua $(INST_LUADIR)/resty/auto-ssl/storage_adapters/file.lua
	install -m 644 lib/resty/auto-ssl/storage_adapters/redis.lua $(INST_LUADIR)/resty/auto-ssl/storage_adapters/redis.lua
	install -d $(INST_LUADIR)/resty/auto-ssl/utils
	install -m 644 lib/resty/auto-ssl/utils/parse_openssl_time.lua $(INST_LUADIR)/resty/auto-ssl/utils/parse_openssl_time.lua
	install -m 644 lib/resty/auto-ssl/utils/random_seed.lua $(INST_LUADIR)/resty/auto-ssl/utils/random_seed.lua
	install -m 644 lib/resty/auto-ssl/utils/shell_execute.lua $(INST_LUADIR)/resty/auto-ssl/utils/shell_execute.lua
	install -m 644 lib/resty/auto-ssl/utils/shuffle_table.lua $(INST_LUADIR)/resty/auto-ssl/utils/shuffle_table.lua
	install -m 644 lib/resty/auto-ssl/utils/start_sockproc.lua $(INST_LUADIR)/resty/auto-ssl/utils/start_sockproc.lua
	install -d $(INST_LUADIR)/resty/auto-ssl/vendor
	install -m 644 lib/resty/auto-ssl/vendor/shell.lua $(INST_LUADIR)/resty/auto-ssl/vendor/shell.lua
	install -d $(INST_BINDIR)/resty-auto-ssl
	install -m 755 bin/letsencrypt_hooks $(INST_BINDIR)/resty-auto-ssl/letsencrypt_hooks
	install -m 755 bin/start_sockproc $(INST_BINDIR)/resty-auto-ssl/start_sockproc
	install -m 755 $(BUILD_DIR)/bin/dehydrated $(INST_BINDIR)/resty-auto-ssl/dehydrated
	install -m 755 $(BUILD_DIR)/bin/sockproc $(INST_BINDIR)/resty-auto-ssl/sockproc

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/bin/dehydrated: | $(BUILD_DIR)
	mkdir -p $(BUILD_DIR)/bin
	curl -fsSL --retry 3 -o $@ "https://raw.githubusercontent.com/lukas2511/dehydrated/$(DEHYDRATED_VERSION)/dehydrated"
	chmod +x $@

$(BUILD_DIR)/stamp-dehydrated-2-$(DEHYDRATED_VERSION): $(BUILD_DIR)/bin/dehydrated
	rm -f $(BUILD_DIR)/stamp-dehydrated-*
	touch $@

$(BUILD_DIR)/stamp-lua-resty-shell-$(LUA_RESTY_SHELL_VERSION): $(ROOT_DIR)/lib/resty/auto-ssl/vendor/shell.lua
	rm -f $(BUILD_DIR)/stamp-lua-resty-shell-*
	touch $@

$(ROOT_DIR)/lib/resty/auto-ssl/vendor/shell.lua:
	mkdir -p $(dir $@)
	curl -fsSL --retry 3 -o $@ "https://raw.githubusercontent.com/juce/lua-resty-shell/$(LUA_RESTY_SHELL_VERSION)/lib/resty/shell.lua"

$(BUILD_DIR)/bin/sockproc: | $(BUILD_DIR)
	mkdir -p $(BUILD_DIR)/bin
	cd $(BUILD_DIR) && curl -fsSL --retry 3 -o sockproc-$(SOCKPROC_VERSION).tar.gz "https://github.com/juce/sockproc/archive/$(SOCKPROC_VERSION).tar.gz"
	cd $(BUILD_DIR) && tar -xf sockproc-$(SOCKPROC_VERSION).tar.gz
	cd $(BUILD_DIR)/sockproc-$(SOCKPROC_VERSION) && make
	cp $(BUILD_DIR)/sockproc-$(SOCKPROC_VERSION)/sockproc $@
	chmod +x $@

$(BUILD_DIR)/stamp-sockproc-2-$(SOCKPROC_VERSION): $(BUILD_DIR)/bin/sockproc
	rm -f $(BUILD_DIR)/stamp-sockproc-*
	touch $@

#
# Testing
#

TEST_LUAROCKS:=/tmp/resty-auto-ssl-test-luarocks
SERVER_LUAROCKS:=/tmp/resty-auto-ssl-server-luarocks

# Only the commands that must load rocks from the test tree get this LUA_PATH.
# Keeping it out of the environment makes `luarocks make` deploy the module into
# the server tree instead of the test tree, which the test nginx then strips.
LUAROCKS_LUA_PATH:=$(TEST_LUAROCKS)/share/lua/5.1/?.lua;$(TEST_LUAROCKS)/share/lua/5.1/?/init.lua;;
LUAROCKS_LUA_CPATH:=$(TEST_LUAROCKS)/lib64/lua/5.1/?.so;$(TEST_LUAROCKS)/lib/lua/5.1/?.so;;
LUAROCKS_ENV:=LUA_PATH="$(LUAROCKS_LUA_PATH)" LUA_CPATH="$(LUAROCKS_LUA_CPATH)"

install-test-deps:
	rm -rf $(TEST_LUAROCKS)
	mkdir -p $(TEST_LUAROCKS)
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install busted 2.0.0-1
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install etlua 1.3.0-1
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install inspect 3.1.1-0
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install lua-resty-http 0.15-0
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install luacheck 0.23.0-1
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install luaposix 34.1.1-1
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install penlight 1.5.4-1
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install luarocks-fetch-gitrec
	rm -rf /tmp/lua-process && git clone -q --depth 1 --recurse-submodules --branch v1.9.0 https://github.com/mah0x211/lua-process.git /tmp/lua-process
	cd /tmp/lua-process && $(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) make rockspecs/process-1.9.0-1.rockspec
	$(LUAROCKS_ENV) luarocks --tree=$(TEST_LUAROCKS) install shell-games 1.0.1-1

lint:
	$(LUAROCKS_ENV) luacheck lib spec

test:
	luarocks --tree=$(TEST_LUAROCKS) make ./lua-resty-auto-ssl-git-1.rockspec
	rm -rf $(SERVER_LUAROCKS)
	luarocks --tree=$(SERVER_LUAROCKS) make ./lua-resty-auto-ssl-git-1.rockspec
	luarocks --tree=$(SERVER_LUAROCKS) install dkjson 2.5-2
	# lua-resty-http logs a warning on every connection when resty.openssl is
	# missing, and the suite asserts warning-free logs. OpenResty bundles it since
	# 1.21, so only the older images need it from the server tree.
	resty -e 'require "resty.openssl.x509.chain"' >/dev/null 2>&1 || luarocks --tree=$(SERVER_LUAROCKS) install lua-resty-openssl 0.7.3-1
	$(LUAROCKS_ENV) busted ./spec

release:
	$(if $(VERSION),,$(error VERSION is not set))
	# Ensure the rockspec has been renamed and updated.
	grep -q -F 'version = "${VERSION}-1"' "lua-resty-auto-ssl-${VERSION}-1.rockspec"
	grep -q -F 'tag = "v${VERSION}"' "lua-resty-auto-ssl-${VERSION}-1.rockspec"
	# Ensure the CHANGELOG has been updated.
	grep -q -F '## ${VERSION} -' CHANGELOG.md
	# Make sure tests pass.
	docker-compose run --rm -v "${PWD}:/app" app make test
	# Check for remote tag.
	git ls-remote -t | grep -F "refs/tags/v${VERSION}^{}"
	# Verify LuaRock can be built locally.
	docker-compose run --rm -v "${PWD}:/app" app luarocks pack "lua-resty-auto-ssl-${VERSION}-1.rockspec"
	# Upload to LuaRocks
	docker-compose run --rm -v "${HOME}/.luarocks/upload_config.lua:/root/.luarocks/upload_config.lua" -v "${PWD}:/app" app luarocks upload "lua-resty-auto-ssl-${VERSION}-1.rockspec"
