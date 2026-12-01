return function(auto_ssl_instance, domain, shmem_only)
  local shmem = ngx.shared.auto_ssl:get("domain:fullchain_der:" .. domain)
  if shmem then
    return true
  elseif shmem_only then
    return false
  end

  local storage = auto_ssl_instance.storage
  local cert, cert_err = storage:get_cert(domain)
  if cert_err then
    -- Otherwise a broken storage looks exactly like "no certificate yet" and
    -- the caller silently issues (or refuses) instead of surfacing the outage.
    ngx.log(ngx.ERR, "auto-ssl: failed to check certificate storage for " .. domain .. ": ", cert_err)
  end
  if cert then
    return true
  end

  return false
end
