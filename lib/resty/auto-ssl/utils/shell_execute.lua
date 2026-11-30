local shell = require "resty.auto-ssl.vendor.shell"
local shell_join = require("shell-games").join
local start_sockproc = require "resty.auto-ssl.utils.start_sockproc"

local max_start_time = 5

-- Poll until sockproc reports itself as started, or the timeout passes.
local function wait_for_sockproc()
  local wait_time = 0
  local sleep_time = 0.01
  while not ngx.shared.auto_ssl_settings:get("sockproc_started") do
    ngx.sleep(sleep_time)
    wait_time = wait_time + sleep_time

    if wait_time > max_start_time then
      return false
    end
  end

  return true
end

-- Make sure the sockproc has started before trying to execute any commands
-- (since it's started by only a single worker in init_worker, it's possible
-- other workers have already finished their init_worker phases before the
-- process is actually started).
local function ensure_sockproc()
  if ngx.shared.auto_ssl_settings:get("sockproc_started") then
    return true
  end

  start_sockproc()
  if wait_for_sockproc() then
    return true
  end

  return false, "sockproc did not start in expected amount of time"
end

return function(args)
  local command = shell_join(args)

  local started, start_err = ensure_sockproc()
  if not started then
    -- Report the failure as a normal command result so callers keep their
    -- single error path instead of indexing into nil.
    return { command = command, status = -1, output = "" }, start_err
  end

  local options = { timeout = 60000 }
  local status, out, err = shell.execute(command, options)

  -- If the script fails because it could not connect to the socket, start
  -- sockproc again and retry once. A command that ran but exited non-zero
  -- produces output and reports a different status.
  if status == -2 and err and string.find(string.lower(err), "no such file or directory", 1, true) then
    ngx.log(ngx.ERR, "auto-ssl: sockproc unexpectedly not available, trying to restart")

    local restarted, restart_err = ensure_sockproc()
    if restarted then
      status, out, err = shell.execute(command, options)
    else
      ngx.log(ngx.ERR, "auto-ssl: ", restart_err)
    end
  end

  return {
    command = command,
    status = status,
    output = out,
  }, err
end
