local random_bytes = require("resty.random").bytes

-- Seed math.randomseed based on random bytes from openssl. This is better than
-- relying on something like os.time(), since that can result in identical
-- seeds for multiple workers started up at the same time.
--
-- Based on https://github.com/bungle/lua-resty-random/blob/17b604f7f7dd217557ca548fc1a9a0d373386480/lib/resty/random.lua#L49-L52
local function seed()
  local num_bytes = 4
  local random = random_bytes(num_bytes, true)
  if not random then
    ngx.log(ngx.WARN, "Could not generate cryptographically secure random data for seeding math.randomseed. Falling back to non-secure random data.")
    random = random_bytes(num_bytes, false)
  end

  local randomseed
  if random and #random >= num_bytes then
    local byte1, byte2, byte3, byte4 = string.byte(random, 1, 4)
    randomseed = byte1 * 0x1000000 + byte2 * 0x10000 + byte3 * 0x100 + byte4
  else
    -- Both sources came back empty (or too short). Seeding should never be a
    -- reason for the worker to fail to start, so fall back to something that
    -- at least differs between the workers of one master.
    ngx.log(ngx.WARN, "Could not generate random data for seeding math.randomseed. Falling back to the current time and worker pid.")
    randomseed = os.time() + ngx.worker.pid()
  end

  return math.randomseed(randomseed)
end

seed()

return seed
