local shell_blocking = require "shell-games"

local _M = {}

local function file_path(self, key)
  return self.options["dir"] .. "/storage/file/" .. ngx.escape_uri(key)
end

function _M.new(auto_ssl_instance)
  local options = {
    dir = auto_ssl_instance:get("dir")
  }

  return setmetatable({ options = options }, { __index = _M })
end

function _M.setup_worker(self)
  local base_dir = self.options["dir"]
  local _, mkdir_err = shell_blocking.capture_combined({ "mkdir", "-p", base_dir .. "/storage/file" }, { umask = "0022" })
  if mkdir_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to create storage directory: ", mkdir_err)
  end
  local _, chmod_err = shell_blocking.capture_combined({ "chmod", "700", base_dir .. "/storage/file" })
  if chmod_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to set storage directory permissions: ", chmod_err)
  end
end

function _M.get(self, key)
  local file, err = io.open(file_path(self, key), "r")
  if err and string.find(err, "No such file") then
    return nil
  elseif err then
    return nil, err
  end

  local content = file:read("*all")
  file:close()
  return content
end

local tmp_counter = 0

function _M.set(self, key, value, options)
  -- Write to a sibling temp file and rename over the target: rename is atomic
  -- within a filesystem, so a concurrent reader sees either the old or the new
  -- content and never the empty window a truncating open would produce.
  local path = file_path(self, key)
  tmp_counter = tmp_counter + 1
  local tmp_path = path .. ".tmp." .. ngx.worker.pid() .. "." .. tmp_counter

  local tmp_file, err = io.open(tmp_path, "w")
  if err then
    ngx.log(ngx.ERR, "auto-ssl: failed to open file for writing: ", err)
    return false, err
  end

  local written, write_err = tmp_file:write(value)
  local closed, close_err = tmp_file:close()
  if not written or not closed then
    os.remove(tmp_path)
    local failure = write_err or close_err
    ngx.log(ngx.ERR, "auto-ssl: failed to write file: ", failure)
    return false, failure
  end

  local renamed, rename_err = os.rename(tmp_path, path)
  if not renamed then
    os.remove(tmp_path)
    ngx.log(ngx.ERR, "auto-ssl: failed to rename file into place: ", rename_err)
    return false, rename_err
  end

  if options and options["exptime"] then
    local _, timer_err = ngx.timer.at(options["exptime"], function(premature)
      if premature then
        return
      end

      -- The key may have been written again since this timer was armed, in
      -- which case the newer value owns the key and must survive.
      local current_value, get_err = _M.get(self, key)
      if get_err then
        ngx.log(ngx.ERR, "auto-ssl: failed to read file before expiry: ", get_err)
        return
      end

      if current_value == value then
        local _, delete_err = _M.delete(self, key)
        if delete_err then
          ngx.log(ngx.ERR, "auto-ssl: failed to remove file after exptime: ", delete_err)
        end
      end
    end)
    if timer_err then
      ngx.log(ngx.ERR, "auto-ssl: failed to schedule expiry timer: ", timer_err)
    end
  end

  return true
end

function _M.delete(self, key)
  local ok, err = os.remove(file_path(self, key))
  if err and string.find(err, "No such file") then
    return false, nil
  elseif err then
    return false, err
  else
    return ok, err
  end
end

function _M.keys_with_suffix(self, suffix)
  local base_dir = self.options["dir"]
  local result, err = shell_blocking.capture_combined({ "find", base_dir .. "/storage/file", "-name", "*" .. ngx.escape_uri(suffix) })
  if err then
    return nil, err
  end

  local keys = {}
  for path in string.gmatch(result["output"], "[^\r\n]+") do
    local filename = ngx.re.sub(path, ".*/", "", "jo")
    local key = ngx.unescape_uri(filename)
    table.insert(keys, key)
  end

  return keys
end

return _M
