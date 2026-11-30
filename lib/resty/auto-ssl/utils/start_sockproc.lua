local auto_ssl = require "resty.auto-ssl"
local lock = require "resty.lock"
local shell_blocking = require "shell-games"

local function start(settings)
  local _, set_false_err = settings:safe_set("sockproc_started", false)
  if set_false_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to set shdict for sockproc_started: ", set_false_err)
  end

  ngx.log(ngx.NOTICE, "auto-ssl: starting sockproc")

  local _, run_err = shell_blocking.capture_combined({ auto_ssl.lua_root .. "/bin/resty-auto-ssl/start_sockproc" }, { umask = "0022" })
  if run_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to start sockproc: ", run_err)
  else
    local _, set_err = settings:safe_set("sockproc_started", true)
    if set_err then
      ngx.log(ngx.ERR, "auto-ssl: failed to set shdict for sockproc_started: ", set_err)
    end
  end
end

return function(force)
  local settings = ngx.shared.auto_ssl_settings
  if not settings then
    -- init_master already logged the actionable config error.
    return
  end

  if settings:get("sockproc_started") and not force then
    return
  end

  -- Add lock to ensure only a single start command is attempted at a time.
  -- resty.lock waits with ngx.sleep, which is not available in
  -- init_worker_by_lua, so workers there only try once and leave the start to
  -- whoever holds the lock.
  local lock_timeout = ngx.get_phase() == "init_worker" and 0 or 5
  local start_lock, new_lock_err = lock:new("auto_ssl_settings", { exptime = 60, timeout = lock_timeout })
  if new_lock_err then
    ngx.log(ngx.ERR, "Failed to create lock: ", new_lock_err)
    return
  end

  local _, lock_err = start_lock:lock("start_sockproc")
  if lock_err then
    return
  end

  -- Another worker may have finished starting sockproc while this one waited
  -- for the lock, so the flag has to be checked again under the lock.
  if settings:get("sockproc_started") and not force then
    local unlock_ok, unlock_err = start_lock:unlock()
    if not unlock_ok then
      ngx.log(ngx.ERR, "auto-ssl: failed to unlock: ", unlock_err)
    end
    return
  end

  local ok, err = pcall(start, settings)
  if not ok then
    ngx.log(ngx.ERR, "auto-ssl: failed to run start_sockproc: ", err)
  end

  local unlock_ok, unlock_err = start_lock:unlock()
  if not unlock_ok then
    ngx.log(ngx.ERR, "auto-ssl: failed to unlock: ", unlock_err)
  end
end
