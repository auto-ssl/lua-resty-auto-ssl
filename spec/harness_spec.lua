local log_tail = require "spec.support.log_tail"
local pl_dir = require "pl.dir"
local process = require "process"
local redis = require "resty.redis"
local server = require "spec.support.server"

-- Tests for the test harness itself: when the harness hangs or hides errors,
-- a broken run looks like a passing one.
describe("harness", function()
  before_each(server.stop)
  after_each(server.stop)

  it("kills a child that ignores SIGTERM", function()
    local proc = assert(process.exec("sh", { "-c", "trap '' TERM; sleep 300" }))
    -- Let the trap be installed before signalling.
    ngx.sleep(0.2)

    local killed_at = ngx.now()
    server.kill(proc)
    assert.is_true(ngx.now() - killed_at < 10)
    assert.is_string(proc:kill(0))
  end)

  it("reaps a child that honors SIGTERM without waiting for the escalation", function()
    local proc = assert(process.exec("sh", { "-c", "sleep 300" }))
    ngx.sleep(0.2)

    local killed_at = ngx.now()
    server.kill(proc)
    assert.is_true(ngx.now() - killed_at < 2)
  end)

  it("matches a pattern that spans several reads", function()
    assert(pl_dir.makepath(server.test_dir))
    local path = server.test_dir .. "/log_tail_split.log"
    local handle = assert(io.open(path, "w"))
    handle:write("first half ")
    handle:close()

    -- Append the rest while read_until is still polling.
    ngx.timer.at(0.7, function()
      local appending = io.open(path, "a")
      if appending then
        appending:write("second half")
        appending:close()
      end
    end)

    local ok, output = log_tail.new(path):read_until("first half second half", nil, 5)
    assert.is_true(ok)
    assert.matches("first half second half", output or "", nil, true)
  end)

  it("closes the log file it reads", function()
    assert(pl_dir.makepath(server.test_dir))
    local path = server.test_dir .. "/log_tail_closed.log"
    local handle = assert(io.open(path, "w"))
    handle:write("value\n")
    handle:close()

    local real_open = io.open
    local opened
    io.open = function(open_path, mode)
      local file_handle, err = real_open(open_path, mode)
      opened = file_handle
      return file_handle, err
    end

    local output = log_tail.new(path):read()
    io.open = real_open

    assert.equal("value\n", output)
    -- Seeking a closed handle raises in Lua 5.1, so pcall is the check.
    assert.is_truthy(opened)
    assert.is_false(pcall(opened.seek, opened))
  end)

  it("restarts redis when it died", function()
    server.start()

    local function ping()
      local r = redis:new()
      assert(r:connect("127.0.0.1", 9999))
      local pong = assert(r:ping())
      r:close()
      return pong
    end

    assert.equal("PONG", ping())
    server.kill(server.redis_process)
    ngx.sleep(0.2)

    server.stop()
    server.start()
    assert.equal("PONG", ping())
  end)
end)
