std = "ngx_lua+busted"

globals = {
  "ngx",
  -- Declared so the specs can stub it; `package` is otherwise read-only.
  "package.searchpath",
}

exclude_files = {
  "lib/resty/auto-ssl/vendor/shell.lua",
}

max_line_length = false
