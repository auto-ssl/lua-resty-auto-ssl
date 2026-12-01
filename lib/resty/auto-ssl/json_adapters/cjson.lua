local cjson = require "cjson.safe"

local _M = {}

function _M.new()
  return setmetatable({}, { __index = _M })
end

-- cjson.safe normally returns nil, err already, but some builds still raise
-- (for example on deeply nested or invalid-UTF-8 input). Normalize so callers
-- only ever have to handle the nil, err contract.
function _M.encode(_, data)
  local ok, encoded, encode_err = pcall(cjson.encode, data)
  if not ok then
    return nil, encoded
  end

  return encoded, encode_err
end

function _M.decode(_, string)
  local ok, data, err = pcall(cjson.decode, string)
  if not ok then
    return nil, data
  end

  return data, err
end

return _M
