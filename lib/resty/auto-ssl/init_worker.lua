local random_seed = require "resty.auto-ssl.utils.random_seed"
local renewal_job = require "resty.auto-ssl.jobs.renewal"
local shell_blocking = require "shell-games"
local start_sockproc = require "resty.auto-ssl.utils.start_sockproc"

-- `mkdir -p` succeeds on a directory that already exists, so the permissions
-- also have to be repaired: a directory left behind by another user, or by an
-- earlier nginx version, would otherwise stay unwritable for the workers.
local function prepare_dir(path)
  local _, mkdir_err = shell_blocking.capture_combined({ "mkdir", "-p", path }, { umask = "0022" })
  if mkdir_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to create ", path, ": ", mkdir_err)
    return
  end

  local _, chmod_err = shell_blocking.capture_combined({ "chmod", "777", path })
  if chmod_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to set permissions on ", path, ": ", chmod_err)
  end
end

return function(auto_ssl_instance)
  local base_dir = auto_ssl_instance:get("dir")
  prepare_dir(base_dir .. "/letsencrypt/.acme-challenges")
  prepare_dir(base_dir .. "/letsencrypt/locks")

  -- random_seed was called during the "init" master phase, but we want to
  -- ensure each worker process's random seed is different, so force another
  -- call in the init_worker phase.
  random_seed()

  -- Without the settings dict init_master bails out, so there is no usable
  -- storage either; init_master already logged the actionable config error.
  if not ngx.shared.auto_ssl_settings then
    return
  end

  local storage = auto_ssl_instance.storage
  local storage_adapter = storage and storage.adapter
  if not storage_adapter then
    -- Both later steps need the storage, and the failure otherwise surfaces
    -- as "attempt to index a nil value" from deep inside this function.
    ngx.log(ngx.ERR, "auto-ssl: no usable storage adapter, skipping worker setup and renewals")
    return
  end

  -- Startup sockproc. This background process allows for non-blocking shell
  -- commands with resty.shell.
  --
  -- We do this in the init_worker phase, so that it will always be started
  -- with the same permissions as the nginx workers (and not the elevated
  -- permissions of the nginx master process).
  --
  -- If we implement a native resty Let's Encrypt ACME client (rather than
  -- relying on dehydrated), then we could get rid of the need for this
  -- background process, which would be nice.
  start_sockproc()

  if storage_adapter.setup_worker then
    storage_adapter:setup_worker()
  end

  renewal_job.spawn(auto_ssl_instance)
end
