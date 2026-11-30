std = "ngx_lua+busted"

globals = {
  "ngx",
  -- Declared so the specs can stub them; the fields are otherwise read-only.
  "package.searchpath",
  "io.open",
}

exclude_files = {
  "lib/resty/auto-ssl/vendor/shell.lua",
}

max_line_length = false
