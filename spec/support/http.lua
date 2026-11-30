local http = require "resty.http"

-- resty.http has no default timeout, so a stuck peer hangs the suite instead of
-- failing it. Every spec client gets one here rather than at 60 call sites.
local _M = {}

function _M.new()
  local client = assert(http.new())
  client:set_timeout(60000)
  return client
end

return _M
