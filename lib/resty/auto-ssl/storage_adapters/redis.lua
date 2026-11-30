local redis = require "resty.redis"

local _M = {}

-- Number of keys a single SCAN step asks for. The server may return more or
-- fewer, this is only a hint.
local scan_chunk = 1000

local function prefixed_key(self, key)
  if self.options["prefix"] then
    return self.options["prefix"] .. ":" .. key
  else
    return key
  end
end

function _M.new(auto_ssl_instance)
  -- Copy the configured table: the defaults below must not leak into the
  -- instance's options, which later reads (and a second adapter) share.
  local configured = auto_ssl_instance:get("redis") or {}
  local options = {}
  for key, value in pairs(configured) do
    options[key] = value
  end

  if not options["host"] then
    options["host"] = "127.0.0.1"
  end

  if not options["port"] then
    options["port"] = 6379
  end

  return setmetatable({ options = options }, { __index = _M })
end

-- Hand the connection back to the cosocket pool instead of leaving it to be
-- closed when the request ends, so subsequent requests can reuse it.
local function release(connection)
  ngx.ctx.auto_ssl_redis_connection = nil

  local ok, err = connection:set_keepalive()
  if not ok then
    ngx.log(ngx.ERR, "auto-ssl: failed to return the redis connection to the pool: ", err)
  end
end

function _M.get_connection(self)
  local connection = ngx.ctx.auto_ssl_redis_connection
  if connection then
    return connection
  end

  connection = redis:new()
  local ok, err

  local connect_options = self.options["connect_options"] or {}
  if self.options["socket"] then
    ok, err = connection:connect(self.options["socket"], connect_options)
  else
    ok, err = connection:connect(self.options["host"], self.options["port"], connect_options)
  end
  if not ok then
    connection:close()
    return false, err
  end

  if self.options["auth"] then
    ok, err = connection:auth(self.options["auth"])
    if not ok then
      connection:close()
      return false, err
    end
  end

  if self.options["db"] then
    ok, err = connection:select(self.options["db"])
    if not ok then
      connection:close()
      return false, err
    end
  end

  ngx.ctx.auto_ssl_redis_connection = connection
  return connection
end

-- The adapter has nothing to prepare at master level (connections belong to
-- the workers); init_master still calls this hook if it exists.
function _M.setup()
end

function _M.get(self, key)
  local connection, connection_err = self:get_connection()
  if connection_err then
    return nil, connection_err
  end

  local res, err = connection:get(prefixed_key(self, key))
  release(connection)

  if res == ngx.null then
    res = nil
  end

  return res, err
end

function _M.set(self, key, value, options)
  local connection, connection_err = self:get_connection()
  if connection_err then
    return false, connection_err
  end

  key = prefixed_key(self, key)

  -- Set the expiry in the same round trip: a separate EXPIRE would be lost if
  -- the worker died in between, and a lock key without a TTL never expires.
  local ok, err
  if options and options["exptime"] then
    ok, err = connection:set(key, value, "ex", options["exptime"])
  else
    ok, err = connection:set(key, value)
  end

  release(connection)

  return ok, err
end

function _M.delete(self, key)
  local connection, connection_err = self:get_connection()
  if connection_err then
    return false, connection_err
  end

  local res, err = connection:del(prefixed_key(self, key))
  release(connection)

  return res, err
end

-- Walk the keyspace in cursor steps instead of one blocking KEYS command.
local function scan_keys(connection, pattern)
  local keys = {}
  local cursor = "0"

  repeat
    local res, err = connection:eval([[
      return redis.call("scan", ARGV[1], "match", ARGV[2], "count", ARGV[3])
    ]], 0, cursor, pattern, scan_chunk)
    if not res then
      return nil, err
    end

    cursor = res[1]
    for _, key in ipairs(res[2] or {}) do
      table.insert(keys, key)
    end
  until cursor == "0"

  return keys
end

function _M.keys_with_suffix(self, suffix)
  local connection, connection_err = self:get_connection()
  if connection_err then
    return false, connection_err
  end

  local keys, err = scan_keys(connection, prefixed_key(self, "*" .. suffix))
  release(connection)

  if err then
    return false, err
  end

  if self.options["prefix"] then
    local unprefixed_keys = {}
    -- First character past the prefix and a colon
    local offset = string.len(self.options["prefix"]) + 2

    for _, key in ipairs(keys) do
      local unprefixed = string.sub(key, offset)
      table.insert(unprefixed_keys, unprefixed)
    end

    keys = unprefixed_keys
  end

  return keys, err
end

return _M
