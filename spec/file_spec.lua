local cjson = require "cjson.safe"
local file = require "pl.file"
local pl_dir = require "pl.dir"
local file_adapter = require "resty.auto-ssl.storage_adapters.file"
local http = require "spec.support.http"
local server = require "spec.support.server"

local function new_adapter(dir)
  return file_adapter.new({
    get = function(_, key)
      if key == "dir" then
        return dir
      end
    end,
  })
end

describe("file", function()
  before_each(server.stop)
  after_each(server.stop)

  describe("adapter", function()
    local dir
    local adapter_count = 0

    before_each(function()
      adapter_count = adapter_count + 1
      dir = server.test_dir .. "/adapter-" .. adapter_count
      assert(pl_dir.makepath(dir))
    end)

    it("never exposes an empty certificate file to a concurrent reader", function()
      local adapter = new_adapter(dir)
      adapter:setup_worker()
      assert.is_true(adapter:set("key", "complete-value"))

      -- Pause the writer between the truncating open and the write to model a
      -- reader that gets scheduled in between.
      local real_open = io.open
      local yielded = false
      io.open = function(path, mode)
        local opened, err = real_open(path, mode)
        if mode == "w" and not yielded then
          yielded = true
          coroutine.yield()
        end
        return opened, err
      end

      local writer = coroutine.create(function()
        adapter:set("key", "new-value")
      end)
      assert.is_true(coroutine.resume(writer))
      io.open = real_open

      assert.equal("complete-value", adapter:get("key"))

      assert.is_true(coroutine.resume(writer))
      assert.equal("new-value", adapter:get("key"))
    end)

    it("logs and does not block when ngx.timer.at fails", function()
      local adapter = new_adapter(dir)
      adapter:setup_worker()
      local real_timer_at = ngx.timer.at
      local real_log = ngx.log
      local logged = {}

      ngx.timer.at = function() return nil, "no timers" end
      ngx.log = function(_, ...)
        table.insert(logged, table.concat({ ... }))
      end

      local ok = adapter:set("key", "value", { exptime = 30 })

      ngx.timer.at = real_timer_at
      ngx.log = real_log

      assert.is_true(ok)
      assert.matches("failed to schedule expiry timer", table.concat(logged, "\n"), nil, true)
    end)

    it("does not delete a lock value that was re-armed before the timer fired", function()
      local adapter = new_adapter(dir)
      adapter:setup_worker()
      local real_timer_at = ngx.timer.at
      local timers = {}

      ngx.timer.at = function(_, callback)
        table.insert(timers, callback)
        return true
      end

      adapter:set("key", "v1", { exptime = 30 })
      adapter:set("key", "v2", { exptime = 300 })

      ngx.timer.at = real_timer_at

      assert.equal(2, #timers)
      timers[1](false)
      assert.equal("v2", adapter:get("key"))
    end)

    it("treats a lock that already expired as unlocked", function()
      local storage = require("resty.auto-ssl.storage").new({
        adapter = new_adapter(dir),
        json_adapter = {},
      })

      local released, err = storage:issue_cert_unlock("example.com", "stale-lock-value")
      assert.equal(nil, err)
      assert.is_true(released)
    end)
  end)

  it("issues and renews certificates", function()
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

    local content = assert(file.read(server.current_test_dir .. "/auto-ssl/storage/file/" .. ngx.escape_uri(server.tunnel_hostname .. ":latest")))
    assert.string(content)

    local data, json_err = cjson.decode(content)
    assert.equal(nil, json_err)
    assert.string(data["fullchain_pem"])

    local error_log = server.nginx_error_log_tail:read()
    assert.matches("issuing new certificate for", error_log, nil, true)

    -- Wait for scheduled renewals to happen (since the check interval is
    -- every 1 second).
    ngx.sleep(3)

    -- Since we don't actually expect the renewal to happen (since our cert
    -- is too new), we'll ensure that the "skipping" message gets logged (so
    -- we're at least sure that the renewal was fired.
    error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for", error_log, nil, true)
    assert.matches("auto-ssl: expiry date is more than 30 days out", error_log, nil, true)

    -- Next, ensure that that we're still able to access things using the
    -- existing certificate even after the renewal was triggered.
    httpc = http.new()
    local _, renewal_connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, renewal_connect_err)

    local _, renewal_ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.equal(nil, renewal_ssl_err)

    local renewal_res, renewal_request_err = httpc:request({ path = "/foo" })
    assert.equal(nil, renewal_request_err)
    assert.equal(200, renewal_res.status)

    local renewal_body, renewal_body_err = renewal_res:read_body()
    assert.equal(nil, renewal_body_err)
    assert.equal("foo", renewal_body)

    error_log = server.nginx_error_log_tail:read()
    assert.Not.matches("issuing new certificate for", error_log, nil, true)

    error_log = server.read_error_log()
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)
end)
