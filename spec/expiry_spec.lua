local cjson = require "cjson.safe"
local file = require "pl.file"
local http = require "spec.support.http"
local server = require "spec.support.server"
local shell_blocking = require "shell-games"

describe("expiry", function()
  before_each(server.stop)
  after_each(server.stop)

  it("stores the expiry date on issuance", function()
    server.start()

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
    assert.matches("issuing new certificate for " .. server.tunnel_hostname, error_log, nil, true)
    assert.Not.matches("auto-ssl: checking certificate renewals for " .. server.tunnel_hostname, error_log, nil, true)
    assert.Not.matches("failed to get the expiry date", error_log, nil, true)

    local cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")
    local content = assert(file.read(cert_path))
    assert.string(content)
    local data = assert(cjson.decode(content))
    assert.number(data["expiry"])
    assert(data["expiry"] > 0, data["expiry"] .. " is not greater than 0")
  end)

  it("fills in missing expiry dates in storage from certificate expiration on renewal", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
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
    assert.matches("issuing new certificate for", error_log, nil, true)

    local cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")
    local content = assert(file.read(cert_path))
    assert.string(content)
    local data = assert(cjson.decode(content))
    local original_expiry = data["expiry"]
    assert.number(data["expiry"])

    -- Unset the expiration time.
    data["expiry"] = nil
    assert.Nil(data["expiry"])

    assert(file.write(cert_path, assert(cjson.encode(data))))

    -- Wait for scheduled renewals to happen.
    ngx.sleep(3)

    error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for " .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("auto-ssl: setting expiration date of " .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("auto-ssl: expiry date is more than 30 days out, skipping renewal: " .. server.tunnel_hostname, error_log, nil, true)

    content = assert(file.read(cert_path))
    assert.string(content)
    data = assert(cjson.decode(content))
    assert.number(data["expiry"])
    assert.equal(original_expiry, data["expiry"])

    error_log = server.read_error_log()
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("invalidates the DER cache after a renewal", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
      ]],
      auto_ssl_http_server_config = [[
        location /der-cache {
          content_by_lua_block {
            local domain = ngx.var.arg_domain
            local cached = ngx.shared.auto_ssl:get("domain:fullchain_der:" .. domain) ~= nil
              and ngx.shared.auto_ssl:get("domain:privkey_der:" .. domain) ~= nil
            ngx.print(tostring(cached))
          }
        }
      ]],
    })

    local function der_cache_state()
      local httpc = http.new()
      local res, err = httpc:request_uri("http://127.0.0.1:9080/der-cache?domain=" .. server.tunnel_hostname)
      assert.equal(nil, err)
      assert.equal(200, res.status)
      return res.body
    end

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.equal(nil, ssl_err)

    assert.equal("true", der_cache_state())

    -- Make the stored certificate due for renewal.
    local cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")
    local relative_to = function(path)
      local content, read_err = file.read(path)
      assert(content, read_err)
      local decoded, decode_err = cjson.decode(content)
      assert(decoded, decode_err)
      return decoded
    end

    local data = relative_to(cert_path)
    data["expiry"] = 1000
    assert(file.write(cert_path, assert(cjson.encode(data))))

    -- dehydrated decides on renewal from its own certificate files, so drop
    -- them to make sure it actually reissues.
    local dehydrated_cert_dir = server.current_test_dir .. "/auto-ssl/letsencrypt/certs/" .. server.tunnel_hostname
    for _, name in ipairs({ "cert.pem", "fullchain.pem", "chain.pem", "privkey.pem" }) do
      os.remove(dehydrated_cert_dir .. "/" .. name)
    end

    -- Wait for a renewal cycle to reach the point where it invalidated the
    -- cache (dehydrated takes a while and may need several cycles).
    local deadline = ngx.now() + 120
    while der_cache_state() ~= "false" do
      assert.is_true(ngx.now() < deadline, "the DER cache was not invalidated in time")
      ngx.sleep(2)
    end

    -- The stale DER must be gone, and the next handshake must re-read the
    -- certificate from storage and be served successfully.
    httpc = http.new()
    local _, renewal_connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, renewal_connect_err)

    local _, renewal_ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.equal(nil, renewal_ssl_err)

    assert.equal("true", der_cache_state())
  end)

  it("removes cert if expiration has expired and renewal fails", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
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
    assert.matches("issuing new certificate for", error_log, nil, true)

    local cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")
    local content = assert(file.read(cert_path))
    assert.string(content)
    local data = assert(cjson.decode(content))
    assert.number(data["expiry"])

    -- Set the expiration time to some time in the past.
    data["expiry"] = 1000

    assert(file.write(cert_path, assert(cjson.encode(data))))

    -- Wait for scheduled renewals to happen. dehydrated only reports the skip
    -- after fetching the account and inspecting the local certificate.
    local skipped, renew_log = server.nginx_error_log_tail:read_until("Skipping renew!", nil, 30)
    assert.is_true(skipped, renew_log)
    error_log = renew_log
    assert.matches("auto-ssl: checking certificate renewals for " .. server.tunnel_hostname, error_log, nil, true)
    assert.matches("Skipping renew!", error_log, nil, true)

    -- Since this cert renewal is still valid, it should still remain despite
    -- being marked as expired.
    content = assert(file.read(cert_path))
    assert.string(content)
    data = assert(cjson.decode(content))
    assert.number(data["expiry"])

    -- Copy the cert to an unresolvable domain to verify that failed renewals
    -- will be removed.
    local unresolvable_cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri("unresolvable-sdjfklsdjf.example:latest")
    local _, cp_err = shell_blocking.capture_combined({ "cp", "-p", cert_path, unresolvable_cert_path })
    assert.equal(nil, cp_err)

    -- Wait for scheduled renewals to happen. The failed renewal still runs
    -- through dehydrated before the certificate is reported as deleted.
    local deleted, fail_log = server.nginx_error_log_tail:read_until("existing certificate is expired, deleting: unresolvable-sdjfklsdjf.example", nil, 60)
    assert.is_true(deleted, fail_log)
    error_log = fail_log

    assert.matches("auto-ssl: checking certificate renewals for unresolvable-sdjfklsdjf.example", error_log, nil, true)
    assert.matches("Ignoring because renew was forced!", error_log, nil, true)
    assert.matches("Domain name does not end with a valid public suffix (TLD)", error_log, nil, true)
    assert.matches("auto-ssl: issuing renewal certificate failed: dehydrated failure", error_log, nil, true)
    assert.matches("auto-ssl: existing certificate is expired, deleting: unresolvable-sdjfklsdjf.example", error_log, nil, true)

    -- The command line is logged when dehydrated fails, and must not leak the
    -- hook server's secret.
    local secret_httpc = http.new()
    local secret_res, secret_err = secret_httpc:request_uri("http://127.0.0.1:9080/hook-server-secret")
    assert.equal(nil, secret_err)
    assert.string(secret_res.body)
    assert.matches("HOOK_SECRET=***", error_log, nil, true)
    assert.Not.matches("HOOK_SECRET=" .. secret_res.body, error_log, nil, true)

    -- Verify that the valid cert still remains (despite being marked as
    -- expired).
    content = assert(file.read(cert_path))
    assert.string(content)
    data = assert(cjson.decode(content))
    assert.number(data["expiry"])

    -- Verify that the failed renewal gets deleted.
    local file_content, file_err = file.read(unresolvable_cert_path)
    assert.equal(nil, file_content)
    assert.matches("No such file or directory", file_err, nil, true)

    error_log = server.read_error_log()
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("renews a certificate that is inside the renewal window", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
      ]],
    })

    -- One day inside the window: the window check must let this through, so
    -- the run either goes on to attempt the renewal or is stopped by
    -- allow_domain -- but never by the window.
    local domain = "expiring.example"
    local renewal = require "resty.auto-ssl.jobs.renewal"
    local handle = assert(io.open(server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(domain .. ":latest"), "w"))
    local seeded, seed_err = cjson.encode({
      fullchain_pem = "fullchain",
      privkey_pem = "privkey",
      expiry = ngx.now() + renewal.renew_window - 24 * 60 * 60,
    })
    assert.is_string(seeded, seed_err)
    handle:write(seeded)
    handle:close()

    ngx.sleep(4)

    local error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for " .. domain, error_log, nil, true)
    assert.Not.matches("expiry date is more than 30 days out, skipping renewal: " .. domain, error_log, nil, true)
    assert.is_truthy(error_log:find("issuing renewal certificate", 1, true) or error_log:find("domain not allowed, not renewing: " .. domain, 1, true))
  end)

  it("removes cert on renewal if expiration has expired and allow_domain is false", function()
    server.start({
      auto_ssl_pre_new = [[
        options["renew_check_interval"] = 1
        options["allow_domain"] = function(domain)
          if string.find(domain, "disallowed.example") then
            return false
          else
            return true
          end
        end
      ]],
    })

    -- Issue a new certificate for a valid domain so we can use that for
    -- copying and manipulation.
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

    -- Copy the cert to a disallowed domain to verify first that non-expired
    -- disallowed certs remain.
    local cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")
    local disallowed_cert_path = server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri("disallowed.example:latest")
    local _, cp_err = shell_blocking.capture_combined({ "cp", "-p", cert_path, disallowed_cert_path })
    assert.equal(nil, cp_err)

    -- Wait for scheduled renewals to happen.
    ngx.sleep(3)

    local error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for disallowed.example", error_log, nil, true)
    assert.matches("auto-ssl: expiry date is more than 30 days out, skipping renewal: disallowed.example", error_log, nil, true)

    local content = assert(file.read(disallowed_cert_path))
    assert.string(content)
    local data = assert(cjson.decode(content))
    assert.number(data["expiry"])

    -- Set the expiration time to some time in the past.
    data["expiry"] = 1000

    assert(file.write(disallowed_cert_path, assert(cjson.encode(data))))

    -- Wait for scheduled renewals to happen.
    ngx.sleep(5)

    -- Verify that the disallowed domain got removed now that the cert was set
    -- to expire in the past.
    error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for disallowed.example", error_log, nil, true)
    assert.matches("auto-ssl: domain not allowed, not renewing: disallowed.example", error_log, nil, true)
    assert.matches(" auto-ssl: existing certificate is expired, deleting: disallowed.example", error_log, nil, true)

    local file_content, file_err = file.read(disallowed_cert_path)
    assert.equal(nil, file_content)
    assert.matches("No such file or directory", file_err, nil, true)

    error_log = server.read_error_log()
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)
end)
