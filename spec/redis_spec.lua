local cjson = require "cjson.safe"
local http = require "spec.support.http"
local redis = require "resty.redis"
local redis_adapter = require "resty.auto-ssl.storage_adapters.redis"
local server = require "spec.support.server"

local function new_adapter(options)
  return redis_adapter.new({
    get = function(_, key)
      if key == "redis" then
        return options
      end
    end,
  })
end

describe("redis", function()
  before_each(server.stop)
  after_each(server.stop)

  describe("adapter", function()
    local function client()
      local r = redis:new()
      assert(r:connect("127.0.0.1", 9999))
      return r
    end

    it("sets the expiry together with the value", function()
      server.start()
      local adapter = new_adapter({ port = 9999 })

      assert.truthy(adapter:set("ttl-key", "value", { exptime = 30 }))

      local r = client()
      local ttl = assert(r:ttl("ttl-key"))
      assert.is_true(ttl > 0 and ttl <= 30)
    end)

    it("closes the connection when authentication fails", function()
      server.start()

      local function connected_clients()
        local r = client()
        local info = assert(r:info("clients"))
        local count = assert(tonumber(string.match(info, "connected_clients:(%d+)")))
        r:close()
        return count
      end

      local baseline = connected_clients()

      local adapter = new_adapter({ port = 9999, auth = "not-the-password" })
      for _ = 1, 5 do
        ngx.ctx.auto_ssl_redis_connection = nil
        local value, connect_err = adapter:get("some-key")
        assert.is_nil(value)
        assert.string(connect_err)
        assert.is_nil(ngx.ctx.auto_ssl_redis_connection)
      end

      -- Give the closed sockets a moment to disappear, then check that the
      -- failed connections were not left open.
      ngx.sleep(0.3)
      assert.is_true(connected_clients() <= baseline)
    end)

    it("returns connections to the pool for reuse", function()
      server.start()
      local adapter = new_adapter({ port = 9999 })

      assert.truthy(adapter:set("pool-key", "value"))

      -- Model the end of a request: the request-scoped cache is gone, so the
      -- next call has to take the connection from the pool instead of opening
      -- a new socket.
      ngx.ctx.auto_ssl_redis_connection = nil
      local connection = assert(adapter:get_connection())
      assert.is_true(connection:get_reused_times() > 0)
    end)

    it("connects through a unix socket", function()
      server.start()
      -- The documented option format is "unix:/path/to/socket".
      local socket = "unix:" .. server.redis_test_dir .. "/redis.sock"
      local adapter = new_adapter({ socket = socket })

      assert.truthy(adapter:set("socket-key", "value"))

      local r = redis:new()
      assert(r:connect(socket))
      assert.equal("value", r:get("socket-key"))
    end)

    it("forwards valid connect options", function()
      server.start()
      local adapter = new_adapter({
        port = 9999,
        connect_options = { pool = "auto-ssl-adapter-pool" },
      })

      assert.truthy(adapter:set("connect-options-key", "value"))
    end)

    it("finds keys by suffix with SCAN instead of KEYS", function()
      server.start()
      local adapter = new_adapter({ port = 9999 })
      assert.truthy(adapter:set("a.example:latest", "a"))
      assert.truthy(adapter:set("b.example:latest", "b"))
      assert.truthy(adapter:set("other", "c"))

      local r = client()
      assert(r:config("resetstat"))

      local keys = assert(adapter:keys_with_suffix(":latest"))
      table.sort(keys)
      assert.same({ "a.example:latest", "b.example:latest" }, keys)

      local stats = assert(r:info("commandstats"))
      assert.matches("cmdstat_scan:", stats, nil, true)
      assert.Not.matches("cmdstat_keys:", stats, nil, true)
    end)
  end)

  it("issues and renews certificates", function()
    server.start({
      auto_ssl_pre_new = [[
        options["storage_adapter"] = "resty.auto-ssl.storage_adapters.redis"
        options["redis"] = {
          port = 9999,
        }
        options["renew_check_interval"] = 1
      ]],
    })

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

      local r = redis:new()
      local redis_connect_ok, redis_connect_err = r:connect("127.0.0.1", 9999)
      assert.equal(nil, redis_connect_err)
      assert.truthy(redis_connect_ok)

      local get_res, get_err = r:get(server.tunnel_hostname .. ":latest")
      assert.equal(nil, get_err)
      assert.string(get_res)

      local data, json_err = cjson.decode(get_res)
      assert.equal(nil, json_err)
      assert.string(data["fullchain_pem"])

      local error_log = server.nginx_error_log_tail:read()
      assert.matches("issuing new certificate for", error_log, nil, true)
    end

    -- Wait for scheduled renewals to happen (since the check interval is
    -- every 1 second).
    ngx.sleep(3)

    -- Since we don't actually expect the renewal to happen (since our cert
    -- is too new), we'll ensure that the "skipping" message gets logged (so
    -- we're at least sure that the renewal was fired.
    local error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for", error_log, nil, true)
    assert.matches("auto-ssl: expiry date is more than 30 days out", error_log, nil, true)

    -- Next, ensure that that we're still able to access things using the
    -- existing certificate even after the renewal was triggered.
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

      error_log = server.nginx_error_log_tail:read()
      assert.Not.matches("issuing new certificate for", error_log, nil, true)
    end

    error_log = server.read_error_log()
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("issues and renews certificates with redis storage prefix", function()
    server.start({
      auto_ssl_pre_new = [[
        options["storage_adapter"] = "resty.auto-ssl.storage_adapters.redis"
        options["redis"] = {
          port = 9999,
          prefix = "key-prefix",
        }
        options["renew_check_interval"] = 1
      ]],
    })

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

      local r = redis:new()
      local redis_connect_ok, redis_connect_err = r:connect("127.0.0.1", 9999)
      assert.equal(nil, redis_connect_err)
      assert.truthy(redis_connect_ok)

      local get_res, get_err = r:get("key-prefix:" .. server.tunnel_hostname .. ":latest")
      assert.equal(nil, get_err)
      assert.string(get_res)

      local data, json_err = cjson.decode(get_res)
      assert.equal(nil, json_err)
      assert.string(data["fullchain_pem"])

      local error_log = server.nginx_error_log_tail:read()
      assert.matches("issuing new certificate for", error_log, nil, true)
    end

    -- Wait for scheduled renewals to happen (since the check interval is
    -- every 1 second).
    ngx.sleep(3)

    -- Since we don't actually expect the renewal to happen (since our cert
    -- is too new), we'll ensure that the "skipping" message gets logged (so
    -- we're at least sure that the renewal was fired.
    local error_log = server.nginx_error_log_tail:read()
    assert.matches("auto-ssl: checking certificate renewals for", error_log, nil, true)
    assert.matches("auto-ssl: expiry date is more than 30 days out", error_log, nil, true)

    -- Next, ensure that that we're still able to access things using the
    -- existing certificate even after the renewal was triggered.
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

      error_log = server.nginx_error_log_tail:read()
      assert.Not.matches("issuing new certificate for", error_log, nil, true)
    end

    error_log = server.read_error_log()
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("allows storage in a separate redis database number", function()
    server.start({
      auto_ssl_pre_new = [[
        options["storage_adapter"] = "resty.auto-ssl.storage_adapters.redis"
        options["redis"] = {
          port = 9999,
          db = 5,
          prefix = "db-test-prefix",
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

    local r = redis:new()
    local redis_connect_ok, redis_connect_err = r:connect("127.0.0.1", 9999)
    assert.equal(nil, redis_connect_err)
    assert.truthy(redis_connect_ok)

    local select_ok, select_err = r:select(5)
    assert.equal(nil, select_err)
    assert.truthy(select_ok)

    local get_res, get_err = r:get("db-test-prefix:" .. server.tunnel_hostname .. ":latest")
    assert.equal(nil, get_err)
    assert.string(get_res)

    -- The adapter must honor the configured database, not just write to it.
    local db0_ok, db0_err = r:select(0)
    assert.equal(nil, db0_err)
    assert.truthy(db0_ok)
    local db0_res, db0_get_err = r:get("db-test-prefix:" .. server.tunnel_hostname .. ":latest")
    assert.equal(nil, db0_get_err)
    assert.equal(ngx.null, db0_res)
    assert(r:select(5))

    local data, json_err = cjson.decode(get_res)
    assert.equal(nil, json_err)
    assert.string(data["fullchain_pem"])

    local error_log = server.read_error_log()
    assert.matches("issuing new certificate for", error_log, nil, true)
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("exposes redis connection in allow_domain callback", function()
    server.start({
      auto_ssl_pre_new = [[
        options["storage_adapter"] = "resty.auto-ssl.storage_adapters.redis"
        options["redis"] = {
          port = 9999,
        }
        options["allow_domain"] = function(domain, allow_domain_auto_ssl)
          ngx.log(ngx.INFO, "allow_domain auto_ssl: " .. type(allow_domain_auto_ssl))
          local redis = allow_domain_auto_ssl.storage.adapter:get_connection()
          ngx.log(ngx.INFO, "allow_domain redis: " .. type(redis))
          redis:set("allow_domain_redis_test", "foo")
          return false
        end
      ]],
    })

    local httpc = http.new()
    local res, err = httpc:request_uri("https://127.0.0.1:9443/foo", {
      ssl_verify = false,
    })
    assert.equal(nil, err)
    assert.equal(200, res.status)
    assert.equal("foo", res.body)

    local r = redis:new()
    local redis_connect_ok, connect_err = r:connect("127.0.0.1", 9999)
    assert.equal(nil, connect_err)
    assert.truthy(redis_connect_ok)

    local get_res, get_err = r:get("allow_domain_redis_test")
    assert.equal(nil, get_err)
    assert.equal("foo", get_res)

    local error_log = server.read_error_log()
    assert.matches("allow_domain auto_ssl: table", error_log, nil, true)
    assert.matches("allow_domain redis: table", error_log, nil, true)
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.Not.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)

  it("accepts additional connect options", function()
    server.start({
      auto_ssl_pre_new = [[
        options["storage_adapter"] = "resty.auto-ssl.storage_adapters.redis"
        options["redis"] = {
          port = 9999,
          connect_options = {
            pool = { "invalid-value" },
          },
        }
      ]],
    })

    local httpc = http.new()
    local _, connect_err = httpc:connect("127.0.0.1", 9443)
    assert.equal(nil, connect_err)

    local _, ssl_err = httpc:ssl_handshake(nil, server.tunnel_hostname, true)
    assert.matches("^%d+: self[%- ]signed certificate$", ssl_err)

    local error_log = server.read_error_log()
    assert.matches("bad argument #%d+ to 'connect'", error_log)
    assert.Not.matches("[warn]", error_log, nil, true)
    assert.matches("[error]", error_log, nil, true)
    assert.Not.matches("[alert]", error_log, nil, true)
    assert.Not.matches("[emerg]", error_log, nil, true)
  end)
end)
