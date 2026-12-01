local cjson = require "cjson.safe"
local file = require "pl.file"
local http = require "spec.support.http"
local server = require "spec.support.server"

describe("renewal", function()
  before_each(server.stop)
  after_each(server.stop)

  it("calls the allow_domain callback on renewals", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
        options["allow_domain"] = function(domain, auto_ssl, ssl_options, renewal)
          ngx.log(ngx.INFO, "allow_domain (renewal=" .. tostring(renewal) .. "): domain=" .. type(domain))
          ngx.log(ngx.INFO, "allow_domain (renewal=" .. tostring(renewal) .. "): auto_ssl=" .. type(auto_ssl))
          ngx.log(ngx.INFO, "allow_domain (renewal=" .. tostring(renewal) .. "): ssl_options=" .. type(ssl_options))
          ngx.log(ngx.INFO, "allow_domain (renewal=" .. tostring(renewal) .. "): renewal=" .. type(renewal))

          if renewal then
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
            auto_ssl:ssl_certificate({})
          }

          location /foo {
            echo -n "foo";
          }
        }
      ]],
    })

    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9444)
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
      assert.matches("allow_domain (renewal=false): domain=string", error_log, nil, true)
      assert.matches("allow_domain (renewal=false): auto_ssl=table", error_log, nil, true)
      assert.matches("allow_domain (renewal=false): ssl_options=table", error_log, nil, true)
      assert.Not.matches("allow_domain (renewal=false): ssl_options=nil", error_log, nil, true)
      assert.matches("allow_domain (renewal=false): renewal=boolean", error_log, nil, true)
    end

    -- Wait for scheduled renewals to happen.
    ngx.sleep(3)

    -- allow_domain should not be called until it's ready to expire.
    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9444)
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
      assert.Not.matches("auto-ssl: issuing new certificate for " .. server.tunnel_hostname, error_log, nil, true)
      assert.matches("auto-ssl: checking certificate renewals for " .. server.tunnel_hostname, error_log, nil, true)
      assert.matches("auto-ssl: expiry date is more than 30 days out, skipping renewal: " .. server.tunnel_hostname, error_log, nil, true)
      assert.Not.matches("allow_domain (renewal=true)", error_log, nil, true)
    end

    -- Alter certificate so that it's expired and up for renewal.
    local cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")
    local content = assert(file.read(cert_path))
    local data = assert(cjson.decode(content))
    assert.number(data["expiry"])
    data["expiry"] = 1000
    assert(file.write(cert_path, assert(cjson.encode(data))))

    -- Wait for scheduled renewals to happen.
    ngx.sleep(3)

    -- allow_domain should not be called until it's ready to expire.
    do
      local httpc = http.new()
      local _, connect_err = httpc:connect("127.0.0.1", 9444)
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
      assert.Not.matches("auto-ssl: issuing new certificate for " .. server.tunnel_hostname, error_log, nil, true)
      assert.matches("auto-ssl: checking certificate renewals for " .. server.tunnel_hostname, error_log, nil, true)
      assert.Not.matches("auto-ssl: expiry date is more than 30 days out, skipping renewal: " .. server.tunnel_hostname, error_log, nil, true)
      assert.matches("allow_domain (renewal=true): domain=string", error_log, nil, true)
      assert.matches("allow_domain (renewal=true): auto_ssl=table", error_log, nil, true)
      assert.matches("allow_domain (renewal=true): ssl_options=nil", error_log, nil, true)
      assert.Not.matches("allow_domain (renewal=true): ssl_options=table", error_log, nil, true)
      assert.matches("allow_domain (renewal=true): renewal=boolean", error_log, nil, true)
      assert.matches("auto-ssl: domain not allowed, not renewing: " .. server.tunnel_hostname, error_log, nil, true)
    end
  end)

  it("returns true, refreshes the expiry and invalidates the cache on a successful renewal", function()
    server.start()

    local renewal = require "resty.auto-ssl.jobs.renewal"
    local ssl_provider = require "resty.auto-ssl.ssl_providers.lets_encrypt"
    local original_issue = ssl_provider.issue_cert

    local domain = "renew-success.example"
    local cert = {
      fullchain_pem = "old-fullchain",
      privkey_pem = "old-privkey",
      cert_pem = "old-cert",
      expiry = 1000,
    }
    local stored_expiry
    local unlocked = 0

    local storage = {
      get_cert = function() return cert end,
      set_cert = function(_, _, _, _, _, expiry)
        stored_expiry = expiry
        return true
      end,
      delete_cert = function() return true end,
      issue_cert_lock = function() return "lock-value" end,
      issue_cert_unlock = function()
        unlocked = unlocked + 1
        return true
      end,
    }

    local issue_calls = 0
    ssl_provider.issue_cert = function(_, issue_domain)
      issue_calls = issue_calls + 1
      assert.equal(domain, issue_domain)
      -- What dehydrated's hook does after a successful renewal.
      storage:set_cert(issue_domain, "new-fullchain", "new-privkey", "new-cert", ngx.now() + 60 * 24 * 60 * 60)
      return true
    end

    local instance = {
      get = function(_, key)
        if key == "dir" then
          return server.current_test_dir .. "/auto-ssl"
        elseif key == "allow_domain" then
          return function() return true end
        end
      end,
    }

    ngx.shared.auto_ssl:set("domain:fullchain_der:" .. domain, "stale")
    ngx.shared.auto_ssl:set("domain:privkey_der:" .. domain, "stale")

    local ok, err = renewal.renew_check_cert(instance, storage, domain)
    ssl_provider.issue_cert = original_issue

    assert.is_true(ok, err)
    assert.equal(1, issue_calls)
    assert.is_number(stored_expiry)
    assert.is_true(stored_expiry > ngx.now())
    assert.equal(1, unlocked)
    assert.is_nil(ngx.shared.auto_ssl:get("domain:fullchain_der:" .. domain))
    assert.is_nil(ngx.shared.auto_ssl:get("domain:privkey_der:" .. domain))
  end)

  it("keeps renewing other domains when one domain raises", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
        options["allow_domain"] = function(domain, auto_ssl, ssl_options, renewal)
          if renewal and domain == "bad.example" then
            error("boom")
          end
          return false
        end
      ]],
    })

    -- Seed three certificates that are up for renewal soon. They are not
    -- expired, so returning false from allow_domain does not delete them.
    local storage_dir = server.current_test_dir .. "/auto-ssl/storage/file"
    for _, domain in ipairs({ "alpha.example", "bad.example", "gamma.example" }) do
      local handle = assert(io.open(storage_dir .. "/" .. ngx.escape_uri(domain .. ":latest"), "w"))
      local encoded = assert(cjson.encode({
        fullchain_pem = "fullchain",
        privkey_pem = "privkey",
        expiry = ngx.now() + 3600,
      }))
      handle:write(encoded)
      handle:close()
    end

    -- Wait for a renewal cycle to run.
    ngx.sleep(4)

    local error_log = server.nginx_error_log_tail:read()
    for _, domain in ipairs({ "alpha.example", "bad.example", "gamma.example" }) do
      assert.matches("auto-ssl: checking certificate renewals for " .. domain, error_log, nil, true)
    end
    assert.matches("auto-ssl: renewal error for bad.example", error_log, nil, true)
  end)
end)
