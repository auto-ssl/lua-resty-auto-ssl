local cjson = require "cjson.safe"
local dir = require "pl.dir"
local file = require "pl.file"
local http = require "spec.support.http"
local pl_utils = require "pl.utils"
local server = require "spec.support.server"
local shell_blocking = require "shell-games"

describe("sanity", function()
  before_each(server.stop)
  after_each(server.stop)

  it("issues a new SSL certificate and returns existing ones", function()
    server.start()

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9443)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
      assert.equal(nil, ssl_err)

      local res, request_err = httpc:request({ path = "/foo" })
      assert.equal(nil, request_err)
      assert.equal(200, res.status)

      local body, body_err = res:read_body()
      assert.equal(nil, body_err)
      assert.equal("foo", body)

      local error_log = server.nginx_error_log_tail:read()
      assert.matches("issuing new certificate for", error_log, nil, true)
    end

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9443)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
      assert.equal(nil, ssl_err)

      local res, request_err = httpc:request({ path = "/foo" })
      assert.equal(nil, request_err)
      assert.equal(200, res.status)

      local body, body_err = res:read_body()
      assert.equal(nil, body_err)
      assert.equal("foo", body)

      local error_log = server.nginx_error_log_tail:read()
      assert.Not.matches("issuing new certificate for", error_log, nil, true)
    end

    local error_log = server.read_error_log()
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("returns the fallback SSL certificate when SNI isn't used", function()
    server.start()

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, nil, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("auto-ssl: could not determine domain for request (SNI not supported?) - using fallback - ", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("disallows all domains for registration by default", function()
    server.start({
      auto_ssl_pre_new = [[
        options["allow_domain"] = nil
      ]]
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("auto-ssl: domain not allowed - using fallback - " .. server.tunnel_hostname, error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("calls the allow_domain function which can perform more complex logic", function()
    server.start({
      auto_ssl_pre_new = [[
        options["allow_domain"] = function(domain)
          ngx.log(ngx.INFO, "allow_domain called: " .. domain)
          if string.find(domain, "not-going-to-find") then
            return true
          else
            return false
          end
        end
      ]],
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("allow_domain called: " .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("auto-ssl: domain not allowed - using fallback - " .. server.tunnel_hostname, error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("options can also be set with the set() function after new()", function()
    server.start({
      auto_ssl_pre_new = [[
        local orig_options = options
        options = nil
      ]],
      auto_ssl_post_new = [[
        auto_ssl:set("dir", orig_options["dir"])
        auto_ssl:set("ca", orig_options["ca"])
        auto_ssl:set("allow_domain", function(domain)
          ngx.log(ngx.INFO, "allow_domain set() called: " .. domain)
          if string.find(domain, "not-going-to-find") then
            return true
          else
            return false
          end
        end)
      ]]
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("allow_domain set() called: " .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("auto-ssl: domain not allowed - using fallback - " .. server.tunnel_hostname, error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("returns the fallback SSL certificate when the domain is allowed and valid, but the domain challenge fails", function()
    server.start()

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, "not-ours-" .. server.tunnel_hostname, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("auto-ssl: issuing new certificate for not-ours-" .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("auto-ssl: dehydrated failed", error_log, nil, true)
    assert.matches("auto-ssl: could not get certificate for not-ours-" .. server.tunnel_hostname, error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("returns the fallback SSL certificate when the domain is allowed, but not resolvable", function()
    server.start()

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, "unresolvable-sdjfklsdjf.example", true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("auto-ssl: issuing new certificate for unresolvable-sdjfklsdjf.example", error_log, nil, true)
    assert.matches("auto-ssl: dehydrated failed", error_log, nil, true)
    assert.matches("auto-ssl: could not get certificate for unresolvable-sdjfklsdjf.example", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("cleans up dehydrated files on certificate registration failure", function()
    server.start()

    local ls_before_result, ls_before_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt" })
    assert.equal(nil, ls_before_err)
    local expected_ls_before = {
      "conf.d",
      "config",
      "locks",
    }
    if server.dehydrated_cached_accounts then
      table.insert(expected_ls_before, "accounts")
    end
    table.sort(expected_ls_before)
    assert.same(expected_ls_before, pl_utils.split(ls_before_result["output"]))

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, "unresolvable-sdjfklsdjf.example", true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("auto-ssl: issuing new certificate for unresolvable-sdjfklsdjf.example", error_log, nil, true)
    assert.matches("auto-ssl: dehydrated failed", error_log, nil, true)
    assert.matches("auto-ssl: could not get certificate for unresolvable-sdjfklsdjf.example", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)

    local ls_result, ls_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt" })
    assert.equal(nil, ls_err)
    assert.same({
      "accounts",
      "certs",
      "chains",
      "conf.d",
      "config",
      "locks",
    }, pl_utils.split(ls_result["output"]))

    local ls_certs_result, ls_certs_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt/certs" })
    assert.equal(nil, ls_certs_err)
    assert.same({}, pl_utils.split(ls_certs_result["output"]))
  end)

  it("allows for custom logic to control domain name to handle lack of SNI support", function()
    server.start({
      auto_ssl_pre_new = [[
        options["request_domain"] = function(ssl, ssl_options)
          local domain, err = ssl.server_name()
          if (not domain or err) and ssl_options and ssl_options["port"] then
            if ssl_options["port"] == 9444 then
              domain = "non-sni-" .. ssl_options["port"] .. ".example"
            elseif ssl_options["port"] == 9445 then
              domain = "non-sni-mismatch-" .. ssl_options["port"] .. ".example"
            elseif ssl_options["port"] == 9447 then
              domain = "non-sni-disallowed-" .. ssl_options["port"] .. ".example"
            end
          end

          return domain, err
        end
        options["allow_domain"] = function(domain, auto_ssl, ssl_options)
          if ssl_options and ssl_options["port"] == 9447 then
            return false
          else
            return true
          end
        end
      ]],
      auto_ssl_http_config = [[
        server {
          listen 9444 ssl;
          ssl_certificate_by_lua_block {
            auto_ssl:ssl_certificate({ port = 9444 })
          }
        }

        server {
          listen 9445 ssl;
          ssl_certificate_by_lua_block {
            auto_ssl:ssl_certificate({ port = 9445 })
          }
        }

        server {
          listen 9446 ssl;
          ssl_certificate_by_lua_block {
            auto_ssl:ssl_certificate({ port = 9446 })
          }
        }

        server {
          listen 9447 ssl;
          ssl_certificate_by_lua_block {
            auto_ssl:ssl_certificate({ port = 9447 })
          }
        }
      ]]
    })

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9444)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, nil, true)
      assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

      local error_log = server.nginx_error_log_tail:read()
      assert.Not.matches("auto-ssl: could not determine domain for request (SNI not supported?) - using fallback - ,", error_log, nil, true)
      assert.matches("auto-ssl: issuing new certificate for non-sni-9444.example", error_log, nil, true)
      assert.matches("auto-ssl: dehydrated failed", error_log, nil, true)
      assert.matches("Domain name does not end with a valid public suffix (TLD)", error_log, nil, true)
      assert.Not.matches("[alert]", error_log, nil, true)
      assert.Not.matches("[emerg]", error_log, nil, true)
    end

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9445)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, nil, true)
      assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

      local error_log = server.nginx_error_log_tail:read()
      assert.Not.matches("auto-ssl: could not determine domain for request (SNI not supported?) - using fallback - ,", error_log, nil, true)
      assert.matches("auto-ssl: issuing new certificate for non-sni-mismatch-9445.example", error_log, nil, true)
      assert.matches("auto-ssl: dehydrated failed", error_log, nil, true)
      assert.matches("Domain name does not end with a valid public suffix (TLD)", error_log, nil, true)
      assert.Not.matches("[alert]", error_log, nil, true)
      assert.Not.matches("[emerg]", error_log, nil, true)
    end

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9446)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, nil, true)
      assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

      local error_log = server.nginx_error_log_tail:read()
      assert.matches("auto-ssl: could not determine domain for request (SNI not supported?) - using fallback - ,", error_log, nil, true)
      assert.Not.matches("auto-ssl: issuing new certificate", error_log, nil, true)
      assert.Not.matches("[error]", error_log, nil, true)
      assert.Not.matches("[alert]", error_log, nil, true)
      assert.Not.matches("[emerg]", error_log, nil, true)
    end

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9447)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, nil, true)
      assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

      local error_log = server.nginx_error_log_tail:read()
      assert.Not.matches("auto-ssl: could not determine domain for request (SNI not supported?) - using fallback - ,", error_log, nil, true)
      assert.matches("auto-ssl: domain not allowed - using fallback - non-sni-disallowed-9447.example", error_log, nil, true)
      assert.Not.matches("auto-ssl: issuing new certificate", error_log, nil, true)
      assert.Not.matches("[warn]", error_log, nil, true)
      assert.Not.matches("[error]", error_log, nil, true)
      assert.Not.matches("[alert]", error_log, nil, true)
      assert.Not.matches("[emerg]", error_log, nil, true)
    end
  end)

  it("deletes dehydrated temporary files after successful cert deployment", function()
    server.start()

    local ls_before_result, ls_before_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt" })
    assert.equal(nil, ls_before_err)
    local expected_ls_before = {
      "conf.d",
      "config",
      "locks",
    }
    if server.dehydrated_cached_accounts then
      table.insert(expected_ls_before, "accounts")
    end
    table.sort(expected_ls_before)
    assert.same(expected_ls_before, pl_utils.split(ls_before_result["output"]))

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.equal(nil, ssl_err)

    local res, request_err = httpc:request({ path = "/foo" })
    assert.equal(nil, request_err)
    assert.equal(200, res.status)

    local body, body_err = res:read_body()
    assert.equal(nil, body_err)
    assert.equal("foo", body)

    local error_log = server.nginx_error_log_tail:read()
    assert.matches("issuing new certificate for", error_log, nil, true)

    local ls_result, ls_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt" })
    assert.equal(nil, ls_err)
    assert.same({
      "accounts",
      "certs",
      "chains",
      "conf.d",
      "config",
      "locks",
    }, pl_utils.split(ls_result["output"]))

    local ls_certs_result, ls_certs_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt/certs" })
    assert.equal(nil, ls_certs_err)
    assert.same({}, pl_utils.split(ls_certs_result["output"]))

    error_log = server.read_error_log()
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("deletes dehydrated temporary files if cert deployment fails", function()
    server.start()

    -- Create a directory where the storage file would normally belong so
    -- that attempt to write this cert to storage will temporarily fail.
    assert(dir.makepath(server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")))

    local ls_before_result, ls_before_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt" })
    assert.equal(nil, ls_before_err)
    local expected_ls_before = {
      "conf.d",
      "config",
      "locks",
    }
    if server.dehydrated_cached_accounts then
      table.insert(expected_ls_before, "accounts")
    end
    table.sort(expected_ls_before)
    assert.same(expected_ls_before, pl_utils.split(ls_before_result["output"]))

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9443)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
      assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

      local error_log = server.nginx_error_log_tail:read()
      assert.matches("auto-ssl: issuing new certificate for", error_log, nil, true)
      assert.matches("auto-ssl: failed to rename file into place:", error_log, nil, true)
      assert.matches("auto-ssl: failed to set cert", error_log, nil, true)
      assert.matches("auto-ssl: dehydrated failed", error_log, nil, true)
      assert.matches("auto-ssl: issuing new certificate failed", error_log, nil, true)
      assert.matches("auto-ssl: could not get certificate for", error_log, nil, true)
    end

    local ls_result, ls_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt" })
    assert.equal(nil, ls_err)
    assert.same({
      "accounts",
      "certs",
      "chains",
      "conf.d",
      "config",
      "locks",
    }, pl_utils.split(ls_result["output"]))

    local ls_certs_result, ls_certs_err = shell_blocking.capture_combined({ "ls", "-1", server.current_test_dir .. "/auto-ssl/letsencrypt/certs" })
    assert.equal(nil, ls_certs_err)
    assert.same({}, pl_utils.split(ls_certs_result["output"]))

    assert(dir.rmtree(server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")))

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9443)
      assert.equal(nil, connect_err)

      local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
      assert.equal(nil, ssl_err)

      local res, request_err = httpc:request({ path = "/foo" })
      assert.equal(nil, request_err)
      assert.equal(200, res.status)

      local body, body_err = res:read_body()
      assert.equal(nil, body_err)
      assert.equal("foo", body)

      local error_log = server.nginx_error_log_tail:read()
      assert.matches("auto-ssl: issuing new certificate for", error_log, nil, true)
      assert.Not.matches("[error]", error_log, nil, true)
      assert.Not.matches("[alert]", error_log, nil, true)
      assert.Not.matches("[emerg]", error_log, nil, true)
    end

    local error_log = server.read_error_log()
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("hook server port can be changed", function()
    server.start({
      auto_ssl_pre_new = [[
        options["hook_server_port"] = 9888
      ]],
      auto_ssl_http_config = [[
        server {
          listen 127.0.0.1:9888;
          client_body_buffer_size 128k;
          client_max_body_size 128k;
          location / {
            content_by_lua_block {
              ngx.log(ngx.INFO, "custom hook_server_port=9888")
              auto_ssl:hook_server()
            }
          }
        }
      ]],
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.equal(nil, ssl_err)

    local res, request_err = httpc:request({ path = "/foo" })
    assert.equal(nil, request_err)
    assert.equal(200, res.status)

    local body, body_err = res:read_body()
    assert.equal(nil, body_err)
    assert.equal("foo", body)

    local error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: issuing new certificate for " .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("custom hook_server_port=9888", error_log, nil, true)
  end)

  it("does not expose test suite libraries to test nginx server", function()
    server.start({
      auto_ssl_http_server_config = [[
        location /lib-test {
          content_by_lua_block {
            local cjson = require "cjson.safe"

            local ok, inspect = pcall(require, "inspect")
            ngx.print(cjson.encode({
              ok = ok,
              inspect = inspect,
            }))

          }
        }
      ]],
    })

    local inspect = require "inspect"
    assert.equal('"inspect"', inspect("inspect"))

    local httpc = http.new()
    local res, request_err = httpc:request_uri("http://127.0.0.1:9080/lib-test")
    assert.equal(nil, request_err)
    assert.equal(200, res.status)
    local data, err = cjson.decode(res.body)
    assert.equal(nil, err)
    assert.equal(false, data["ok"])
    assert.string(data["inspect"])
    assert.matches("not found", data["inspect"], nil, true)
  end)

  it("keeps the fallback certificate when setting the certificate fails", function()
    -- Restoring the fallback needs the request's SSL*, which only exists in
    -- lua-nginx-module 0.10.10+ (OpenResty 1.15.8.1+).
    if not require("ngx.ssl").get_req_ssl_pointer then
      return pending("OpenResty too old to read the fallback certificate back")
    end

    server.start({
      auto_ssl_pre_new = [[
        local ssl = require "ngx.ssl"
        ssl.set_der_cert = function() return nil, "simulated failure" end
      ]],
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: failed to set certificate for " .. server.tunnel_hostname .. " - using fallback - failed to set certificate - simulated failure", error_log, nil, true)
  end)

  it("caches the OCSP response per certificate instead of per domain", function()
    server.start({
      auto_ssl_http_server_config = [[
        location /ocsp-cache {
          content_by_lua_block {
            local cjson = require "cjson.safe"
            local domain = ngx.var.arg_domain
            local keys = {}
            for _, key in ipairs(ngx.shared.auto_ssl:get_keys(0)) do
              if string.find(key, "^domain:ocsp:", 1) then
                table.insert(keys, key)
              end
            end
            ngx.print(cjson.encode({
              legacy_key_used = ngx.shared.auto_ssl:get("domain:ocsp:" .. domain) ~= nil,
              keys = keys,
            }))
          }
        }
      ]],
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.equal(nil, ssl_err)

    local res, request_err = httpc:request_uri("http://127.0.0.1:9080/ocsp-cache?domain=" .. server.tunnel_hostname)
    assert.equal(nil, request_err)
    assert.equal(200, res.status)

    local data, json_err = cjson.decode(res.body)
    assert.equal(nil, json_err)
    assert.is_false(data["legacy_key_used"])
    assert.equal(1, #data["keys"])
    -- sha1 of the certificate chain, lower-case hex.
    assert.matches("^domain:ocsp:%x+$", data["keys"][1])
  end)

  describe("startup", function()
    it("seeds math.random when no random data is available", function()
      local resty_random = require "resty.random"
      local original_bytes = resty_random.bytes
      resty_random.bytes = function() return nil end

      package.loaded["resty.auto-ssl.utils.random_seed"] = nil
      local ok, err = pcall(require, "resty.auto-ssl.utils.random_seed")

      resty_random.bytes = original_bytes
      package.loaded["resty.auto-ssl.utils.random_seed"] = nil

      assert.is_true(ok, tostring(err))
    end)

    it("does not write the defaults into the options table it is given", function()
      local auto_ssl = require "resty.auto-ssl"
      local options = {}

      local first = auto_ssl.new(options)
      local keys = {}
      for key in pairs(options) do
        keys[#keys + 1] = key
      end
      assert.same({}, keys)
      assert.equal("/etc/resty-auto-ssl", first:get("dir"))

      -- The same (still empty) table has to remain usable for a second
      -- instance, with the defaults applied again.
      local second = auto_ssl.new(options)
      assert.equal(86400, second:get("renew_check_interval"))
    end)

    it("quotes the values written to the dehydrated config", function()
      server.start({
        auto_ssl_pre_new = [[
          options["ca"] = "/tmp/some dir with spaces/ca.pem"
        ]],
      })

      local config = assert(file.read(server.current_test_dir .. "/auto-ssl/letsencrypt/config"))
      -- Plain find: Lua's `^`/`$` anchors do not span lines and the file ends
      -- with a newline.
      assert.is_truthy(config:find("\nCA='/tmp/some dir with spaces/ca.pem'\n", 1, true))
      assert.is_truthy(config:find("\nCONFIG_D='", 1, true))
    end)

    it("logs a storage error instead of treating it as a missing certificate", function()
      server.start()
      local has_certificate = require "resty.auto-ssl.utils.has_certificate"

      local instance = {
        storage = {
          get_cert = function() return nil, "storage connection refused" end,
        },
      }

      local original_log = ngx.log
      local lines = {}
      ngx.log = function(_, ...)
        local parts = {}
        for i = 1, select("#", ...) do
          parts[i] = tostring((select(i, ...)))
        end
        lines[#lines + 1] = table.concat(parts)
      end

      local found = has_certificate(instance, "storage-error.example")
      ngx.log = original_log

      assert.is_false(found)
      assert.matches("auto-ssl: failed to check certificate storage for storage-error.example: storage connection refused", table.concat(lines, "\n"), nil, true)
    end)

    it("logs a clear error when there is no storage adapter", function()
      server.start()
      local init_worker = require "resty.auto-ssl.init_worker"

      local instance = {
        storage = {},
        get = function(_, key)
          if key == "dir" then
            return server.current_test_dir .. "/auto-ssl"
          elseif key == "renew_check_interval" then
            return 3600
          end
        end,
      }

      -- init_worker runs in this worker, so its log lines go to the runner's
      -- error log, not the test server's; capture them off ngx.log instead.
      local original_log = ngx.log
      local lines = {}
      ngx.log = function(_, ...)
        local parts = {}
        for i = 1, select("#", ...) do
          parts[i] = tostring((select(i, ...)))
        end
        lines[#lines + 1] = table.concat(parts)
      end

      local ok, err = pcall(init_worker, instance)
      ngx.log = original_log

      assert.is_true(ok, err)
      assert.matches("auto-ssl: no usable storage adapter", table.concat(lines, "\n"), nil, true)
    end)
  end)

  describe("lets_encrypt provider", function()
    local lets_encrypt = require "resty.auto-ssl.ssl_providers.lets_encrypt"

    it("rejects an empty domain before dehydrated and cleanup can wipe the certs directory", function()
      -- Cleaning up for an empty domain resolves the path to
      -- <dir>/letsencrypt/certs/ and removes every certificate stored there.
      local tmp = "spec/tmp/lets_encrypt_provider"
      assert(dir.makepath(tmp))
      dir.rmtree(tmp)
      local certs = tmp .. "/letsencrypt/certs"
      assert(dir.makepath(certs))
      local marker = certs .. "/marker"
      local handle = assert(io.open(marker, "w"))
      handle:close()

      ngx.shared.auto_ssl_settings:set("hook_server:secret", "secret")

      local instance = {
        lua_root = "build",
        get = function(_, key)
          if key == "dir" then
            return tmp
          elseif key == "hook_server_port" then
            return 9080
          end
        end,
        storage = { get_cert = function() return nil end },
      }

      local cert, issue_err = lets_encrypt.issue_cert(instance, "")
      assert.equal(nil, cert)
      assert.matches("invalid domain", issue_err, nil, true)

      local reopened = io.open(marker)
      assert.is_truthy(reopened)
      reopened:close()
    end)

    it("reports a missing dir from cleanup", function()
      local instance = { get = function() return nil end }

      local ran, ok, cleanup_err = pcall(lets_encrypt.cleanup, instance, "example.com")
      assert.is_true(ran, tostring(ok))
      assert.equal(nil, ok)
      assert.matches("dir must be a string", cleanup_err, nil, true)
    end)
  end)

  describe("lua_root", function()
    it("fails with a readable error when the module cannot be located", function()
      local searchpath = package.searchpath
      package.loaded["resty.auto-ssl"] = nil

      package.searchpath = function() return nil end
      local ok, err = pcall(require, "resty.auto-ssl")

      package.searchpath = searchpath
      package.loaded["resty.auto-ssl"] = nil

      assert.is_false(ok)
      assert.is_truthy(err:find("unable to locate resty.auto-ssl on package.path", 1, true), err)
    end)

    it("fails with a readable error when the module path has the wrong layout", function()
      local searchpath = package.searchpath
      package.loaded["resty.auto-ssl"] = nil

      package.searchpath = function() return "resty/auto-ssl.lua" end
      local ok, err = pcall(require, "resty.auto-ssl")

      package.searchpath = searchpath
      package.loaded["resty.auto-ssl"] = nil

      assert.is_false(ok)
      assert.is_truthy(err:find("unable to determine lua_root of resty.auto-ssl from resty/auto-ssl.lua", 1, true), err)
    end)
  end)
end)
