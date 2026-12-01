local dkjson = require "dkjson"

local _M = {}

function _M.new()
  return setmetatable({}, { __index = _M })
end

-- dkjson raises where the safe cjson variant returns nil, err. Normalize both
-- so callers only ever have to handle the nil, err contract.
function _M.encode(_, data)
  local ok, encoded = pcall(dkjson.encode, data)
  if not ok then
    return nil, encoded
  end

  return encoded
end

function _M.decode(_, string)
  local ok, data, _, err = pcall(dkjson.decode, string)
  if not ok then
    return nil, data
  end

  return data, err
end

return _M
