local http = require "resty.http"
local lock = require "resty.lock"
local ocsp = require "ngx.ocsp"
local ssl = require "ngx.ssl"
local ssl_provider = require "resty.auto-ssl.ssl_providers.lets_encrypt"
local str = require "resty.string"

-- lua-resty-http pulls in lua-resty-openssl, which on load resolves the NIDs of
-- key types that OpenSSL 1.1.0 doesn't know yet (X25519, ED25519, X448, ED448).
-- Those failed lookups are left behind on the process-wide OpenSSL error queue.
-- This module is loaded from within ssl_certificate_by_lua*, and on the next
-- SSL_do_handshake() nginx picks up that stale error and aborts the handshake,
-- so drop the queue entries after loading.
local ffi_ok, ffi = pcall(require, "ffi")
if ffi_ok then
  pcall(function() ffi.C.ERR_clear_error() end)
  -- Only needed by the fallback restore below. Declared here rather than
  -- depending on whatever another module happened to declare; a duplicate
  -- declaration of the same prototype is a no-op.
  pcall(ffi.cdef, [[
    int i2d_X509(void *x509, unsigned char **out);
    int i2d_PrivateKey(void *pkey, unsigned char **out);
    void *SSL_get_certificate(void *ssl);
    void *SSL_get_privatekey(void *ssl);
    int ngx_http_lua_ffi_ssl_set_der_certificate(void *r, const char *data, size_t len, char **err);
    int ngx_http_lua_ffi_ssl_set_der_private_key(void *r, const char *data, size_t len, char **err);
  ]])
end
local base = require "resty.core.base"

local function convert_to_der_and_cache(domain, cert)
  -- Convert certificate from PEM to DER format.
  local fullchain_der, fullchain_der_err = ssl.cert_pem_to_der(cert["fullchain_pem"])
  if not fullchain_der or fullchain_der_err then
    return nil, "failed to convert certificate chain from PEM to DER: " .. (fullchain_der_err or "")
  end

  -- Convert private key from PEM to DER format.
  local privkey_der, privkey_der_err = ssl.priv_key_pem_to_der(cert["privkey_pem"])
  if not privkey_der or privkey_der_err then
    return nil, "failed to convert private key from PEM to DER: " .. (privkey_der_err or "")
  end

  -- Cache DER formats in memory for 1 hour (so renewals will get picked up
  -- across multiple servers).
  local _, set_fullchain_err, set_fullchain_forcible = ngx.shared.auto_ssl:set("domain:fullchain_der:" .. domain, fullchain_der, 3600)
  if set_fullchain_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to set shdict cache of certificate chain for " .. domain .. ": ", set_fullchain_err)
  elseif set_fullchain_forcible then
    ngx.log(ngx.ERR, "auto-ssl: 'lua_shared_dict auto_ssl' might be too small - consider increasing its configured size (old entries were removed while adding certificate chain for " .. domain .. ")")
  end

  local _, set_privkey_err, set_privkey_forcible = ngx.shared.auto_ssl:set("domain:privkey_der:" .. domain, privkey_der, 3600)
  if set_privkey_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to set shdict cache of private key for " .. domain .. ": ", set_privkey_err)
  elseif set_privkey_forcible then
    ngx.log(ngx.ERR, "auto-ssl: 'lua_shared_dict auto_ssl' might be too small - consider increasing its configured size (old entries were removed while adding private key for " .. domain .. ")")
  end

  return {
    fullchain_der = fullchain_der,
    privkey_der = privkey_der,
  }
end

local function invalidate_der_cache(domain)
  -- Delete both entries at once; leaving one behind would let the mismatch
  -- fall through to storage anyway, but then a reader could see a stale chain
  -- with a fresh key.
  ngx.shared.auto_ssl:delete("domain:fullchain_der:" .. domain)
  ngx.shared.auto_ssl:delete("domain:privkey_der:" .. domain)
end

local function issue_cert_unlock(domain, storage, local_lock, distributed_lock_value)
  if local_lock then
    local _, local_unlock_err = local_lock:unlock()
    if local_unlock_err then
      ngx.log(ngx.ERR, "auto-ssl: failed to unlock: ", local_unlock_err)
    end
  end

  if distributed_lock_value then
    local _, distributed_unlock_err = storage:issue_cert_unlock(domain, distributed_lock_value)
    if distributed_unlock_err then
      ngx.log(ngx.ERR, "auto-ssl: failed to unlock: ", distributed_unlock_err)
    end
  end
end

local function issue_cert(auto_ssl_instance, storage, domain)
  -- Before issuing a cert, create a local lock to ensure multiple workers
  -- don't simultaneously try to register the same cert. The shell command that
  -- runs dehydrated may take up to 60s, so the lock has to outlive it
  -- comfortably (a retry can add another run on top).
  local local_lock, new_local_lock_err = lock:new("auto_ssl", { exptime = 300, timeout = 65 })
  if new_local_lock_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to create lock: ", new_local_lock_err)
    return nil, new_local_lock_err
  end
  local _, local_lock_err = local_lock:lock("issue_cert:" .. domain)
  if local_lock_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to obtain lock: ", local_lock_err)
    return nil, local_lock_err
  end

  -- Also add a lock to the configured storage adapter, which allows for a
  -- distributed lock across multiple servers (depending on the storage
  -- adapter).
  local distributed_lock_value, distributed_lock_err = storage:issue_cert_lock(domain)
  if distributed_lock_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to obtain lock: ", distributed_lock_err)
    issue_cert_unlock(domain, storage, local_lock, nil)
    return nil, distributed_lock_err
  end

  -- After obtaining the local and distributed lock, see if the certificate
  -- has already been registered.
  local cert, err = storage:get_cert(domain)
  if err then
    ngx.log(ngx.ERR, "auto-ssl: error fetching certificate from storage for ", domain, ": ", err)
  end

  if cert and cert["fullchain_pem"] and cert["privkey_pem"] then
    issue_cert_unlock(domain, storage, local_lock, distributed_lock_value)
    return cert
  end

  ngx.log(ngx.NOTICE, "auto-ssl: issuing new certificate for ", domain)
  cert, err = ssl_provider.issue_cert(auto_ssl_instance, domain)
  if err then
    ngx.log(ngx.ERR, "auto-ssl: issuing new certificate failed: ", err)
  end

  issue_cert_unlock(domain, storage, local_lock, distributed_lock_value)
  return cert, err
end

local function get_cert_der(auto_ssl_instance, domain, ssl_options)
  -- Look for the certificate in shared memory first.
  local fullchain_der = ngx.shared.auto_ssl:get("domain:fullchain_der:" .. domain)
  local privkey_der = ngx.shared.auto_ssl:get("domain:privkey_der:" .. domain)
  if fullchain_der and privkey_der then
    return {
      fullchain_der = fullchain_der,
      privkey_der = privkey_der,
      newly_issued = false,
    }
  end

  -- Check to ensure the domain is one we allow for handling SSL.
  --
  -- Note: We perform this after the memory lookup, so more costly
  -- "allow_domain" lookups can be avoided for cached certs. However, we will
  -- perform this before the storage lookup, since the storage lookup could
  -- also be more costly (or blocking in the case of the file storage adapter).
  -- We may want to consider caching the results of allow_domain lookups
  -- (including negative caching or disallowed domains).
  local allow_domain = auto_ssl_instance:get("allow_domain")
  if not allow_domain(domain, auto_ssl_instance, ssl_options, false) then
    return nil, "domain not allowed"
  end

  -- Next, look for the certificate in permanent storage (which can be shared
  -- across servers depending on the storage).
  local storage = auto_ssl_instance.storage
  local cert, get_cert_err = storage:get_cert(domain)
  if get_cert_err then
    ngx.log(ngx.ERR, "auto-ssl: error fetching certificate from storage for ", domain, ": ", get_cert_err)
  end

  if cert and cert["fullchain_pem"] and cert["privkey_pem"] then
    local cert_der, cert_der_err = convert_to_der_and_cache(domain, cert)

    if cert_der_err then
      ngx.log(ngx.ERR, "auto-ssl: error converting certificate for ", domain, ": ", cert_der_err)
    end

    if not cert_der then
      return nil, "empty cert_der received"
    end

    cert_der["newly_issued"] = false
    return cert_der
  end

  -- Finally, issue a new certificate if one hasn't been found yet.
  if not ssl_options or ssl_options["generate_certs"] ~= false then
    local issue_err
    cert, issue_err = issue_cert(auto_ssl_instance, storage, domain)
    if cert and cert["fullchain_pem"] and cert["privkey_pem"] then
      local cert_der, cert_der_err = convert_to_der_and_cache(domain, cert)
      if cert_der_err then
        ngx.log(ngx.ERR, "auto-ssl: error converting certificate for ", domain, ": ", cert_der_err)
      end

      if not cert_der then
        return nil, "empty cert_der received"
      end

      cert_der["newly_issued"] = true
      return cert_der
    end

    if issue_err then
      return nil, "failed to issue certificate: " .. issue_err
    end
  else
    return nil, "did not issue certificate, because the generate_certs setting is false"
  end

  -- Return an error if issuing the certificate failed.
  return nil, "failed to get or issue certificate"
end

local function get_ocsp_response(fullchain_der, auto_ssl_instance)
  -- Pull the OCSP URL to hit out of the certificate chain.
  local ocsp_url, ocsp_responder_err = ocsp.get_ocsp_responder_from_der_chain(fullchain_der)
  if not ocsp_url and not ocsp_responder_err then
	-- There is no OCSP responder, stop silently
	return "", nil
  elseif not ocsp_url then
    return nil, "failed to get OCSP responder: " .. (ocsp_responder_err or "")
  end

  -- Generate the OCSP request body.
  local ocsp_req, ocsp_request_err = ocsp.create_ocsp_request(fullchain_der)
  if not ocsp_req then
    return nil, "failed to create OCSP request: " .. (ocsp_request_err or "")
  end

  -- Make the OCSP request against the OCSP server.
  local httpc = http.new()
  httpc:set_timeout(10000)
  local http_proxy_options = auto_ssl_instance:get("http_proxy_options")
  if http_proxy_options then
    httpc:set_proxy_options(http_proxy_options)
  end

  local res, req_err = httpc:request_uri(ocsp_url, {
    method = "POST",
    body = ocsp_req,
    headers = {
      ["Content-Type"] = "application/ocsp-request",
    }
  })

  -- Perform various checks to ensure we have a valid OCSP response.
  if not res then
    return nil, "OCSP responder query failed (" .. (ocsp_url or "") .. "): " .. (req_err or "")
  end

  if res.status ~= 200 then
    return nil, "OCSP responder returns bad HTTP status code (" .. (ocsp_url or "") .. "): " .. (res.status or "")
  end

  local ocsp_resp = res.body
  if not ocsp_resp or ocsp_resp == "" then
    return nil, "OCSP responder returns bad response body (" .. (ocsp_url or "") .. "): " .. (ocsp_resp or "")
  end

  local ok, ocsp_validate_err, next_update = ocsp.validate_ocsp_response(ocsp_resp, fullchain_der)
  if not ok then
    return nil, "failed to validate OCSP response (" .. (ocsp_url or "") .. "): " .. (ocsp_validate_err or "")
  end

  return ocsp_resp, nil, next_update
end

local function set_ocsp_stapling(domain, cert_der, auto_ssl_instance)
  -- Key the response on the certificate itself: a renewal produces a new
  -- certificate and must not keep stapling the old certificate's response.
  local cache_key = "domain:ocsp:" .. str.to_hex(ngx.sha1_bin(cert_der["fullchain_der"]))
  local ocsp_resp = ngx.shared.auto_ssl:get(cache_key)
  if not ocsp_resp then
    -- If the certificate was just issued on the current request, wait 1 second
    -- before making the initial OCSP request. Otherwise Let's Encrypt seems to
    -- return an Unauthorized response.
    if cert_der["newly_issued"] then
      ngx.sleep(1)
    end

    local ocsp_response_err, next_update
    ocsp_resp, ocsp_response_err, next_update = get_ocsp_response(cert_der["fullchain_der"], auto_ssl_instance)
    if ocsp_response_err then
      return false, "failed to get ocsp response: " .. (ocsp_response_err or "")
    end

    -- Cache the OCSP stapling response for at most 1 hour (this is what nginx
    -- does by default), but never past the responder's nextUpdate.
    local ttl = 3600
    if next_update then
      local remaining = next_update - ngx.time()
      if remaining < ttl then
        ttl = remaining
      end
    end
    if ttl < 1 then
      ttl = 1
    end

    local _, set_ocsp_err, set_ocsp_forcible = ngx.shared.auto_ssl:set(cache_key, ocsp_resp, ttl)
    if set_ocsp_err then
      ngx.log(ngx.ERR, "auto-ssl: failed to set shdict cache of OCSP response for " .. domain .. ": ", set_ocsp_err)
    elseif set_ocsp_forcible then
      ngx.log(ngx.ERR, "auto-ssl: 'lua_shared_dict auto_ssl' might be too small - consider increasing its configured size (old entries were removed while adding OCSP response for " .. domain .. ")")
    end
  end

  -- Set the OCSP stapling response.
  if ocsp_resp ~= "" then
    local ok, ocsp_status_err = ocsp.set_ocsp_status_resp(ocsp_resp)
    if not ok then
      return false, "failed to set ocsp status resp: " .. (ocsp_status_err or "")
    end
  end

  return true
end

-- DER-encode an X509/EVP_PKEY via the matching i2d_* function.
local function der_encode(obj, encode)
  local len = encode(obj, nil)
  if not len or len <= 0 then
    return nil
  end

  local buf = ffi.new("uint8_t[?]", len)
  local cursor = ffi.new("uint8_t *[1]")
  cursor[0] = buf
  if encode(obj, cursor) <= 0 then
    return nil
  end

  return ffi.string(buf, len)
end

-- Clearing the certificates on the SSL connection drops the server's
-- configured fallback as well, so a failed attempt to install the issued
-- certificate would leave the handshake without any certificate. This grabs
-- the fallback pair first, so it can be put back if the setters fail.
local function capture_fallback_cert()
  if not ffi_ok then
    return nil
  end

  -- Reading the request's SSL* needs lua-nginx-module 0.10.10 (OpenResty
  -- 1.15.8.1+). Older builds cannot get the configured fallback back, so they
  -- leave it in place and simply skip the restore step.
  if not ssl.get_req_ssl_pointer then
    return nil
  end

  local ok, fallback = pcall(function()
    local ssl_conn = ssl.get_req_ssl_pointer()
    return {
      fullchain_der = der_encode(ffi.C.SSL_get_certificate(ssl_conn), ffi.C.i2d_X509),
      privkey_der = der_encode(ffi.C.SSL_get_privatekey(ssl_conn), ffi.C.i2d_PrivateKey),
    }
  end)
  if not ok then
    ngx.log(ngx.ERR, "auto-ssl: failed to read the fallback certificate: ", fallback)
    return nil
  end
  if not fallback.fullchain_der or not fallback.privkey_der then
    ngx.log(ngx.ERR, "auto-ssl: failed to read the fallback certificate")
    return nil
  end

  return fallback
end

local function restore_fallback_cert(fallback)
  if not fallback then
    return
  end

  -- Go through the raw FFI setters rather than the ngx.ssl wrappers: a caller
  -- may have replaced those wrappers, and the fallback must be restored even
  -- then.
  local request = base.get_request()
  if not request then
    ngx.log(ngx.ERR, "auto-ssl: no request available to restore the fallback certificate")
    return
  end

  local errmsg = base.get_errmsg_ptr()
  ssl.clear_certs()

  local rc = ffi.C.ngx_http_lua_ffi_ssl_set_der_certificate(request, fallback.fullchain_der, #fallback.fullchain_der, errmsg)
  if rc ~= 0 then
    ngx.log(ngx.ERR, "auto-ssl: failed to restore the fallback certificate: ", ffi.string(errmsg[0]))
    return
  end

  rc = ffi.C.ngx_http_lua_ffi_ssl_set_der_private_key(request, fallback.privkey_der, #fallback.privkey_der, errmsg)
  if rc ~= 0 then
    ngx.log(ngx.ERR, "auto-ssl: failed to restore the fallback private key: ", ffi.string(errmsg[0]))
  end
end

local function set_response_cert(auto_ssl_instance, domain, cert_der)
  local ok, err

  -- Remember the fallback certificates, then clear them: the setters would
  -- otherwise stack on top of them.
  local fallback = capture_fallback_cert()
  ok, err = ssl.clear_certs()
  if not ok then
    return nil, "failed to clear existing (fallback) certificates - " .. (err or "")
  end

  -- Set the public certificate chain.
  ok, err = ssl.set_der_cert(cert_der["fullchain_der"])
  if not ok then
    restore_fallback_cert(fallback)
    return nil, "failed to set certificate - " .. (err or "")
  end

  -- Set the private key.
  ok, err = ssl.set_der_priv_key(cert_der["privkey_der"])
  if not ok then
    restore_fallback_cert(fallback)
    return nil, "failed to set private key - " .. (err or "")
  end

  -- Staple the OCSP response last, so it belongs to the certificate that was
  -- just installed rather than to whatever was on the connection before.
  ok, err = set_ocsp_stapling(domain, cert_der, auto_ssl_instance)
  if not ok then
    ngx.log(auto_ssl_instance:get("ocsp_stapling_error_level"), "auto-ssl: failed to set ocsp stapling for ", domain, " - continuing anyway - ", err)
  end
end

local function do_ssl(auto_ssl_instance, ssl_options)
  -- Determine the domain making the SSL request with SNI.
  local request_domain = auto_ssl_instance:get("request_domain")
  local domain, domain_err = request_domain(ssl, ssl_options)
  if not domain or domain_err then
    ngx.log(ngx.WARN, "auto-ssl: could not determine domain for request (SNI not supported?) - using fallback - " .. (domain_err or ""))
    return
  end

  -- Get or issue the certificate for this domain.
  local cert_der, get_cert_der_err = get_cert_der(auto_ssl_instance, domain, ssl_options)
  if get_cert_der_err then
    if get_cert_der_err == "domain not allowed" then
      ngx.log(ngx.NOTICE, "auto-ssl: domain not allowed - using fallback - ", domain)
    else
      ngx.log(ngx.ERR, "auto-ssl: could not get certificate for ", domain, " - using fallback - ", get_cert_der_err)
    end
    return
  elseif not cert_der or not cert_der["fullchain_der"] or not cert_der["privkey_der"] then
    ngx.log(ngx.ERR, "auto-ssl: certificate data unexpectedly missing for ", domain, " - using fallback")
    return
  end

  -- Set the certificate on the response.
  local _, set_response_cert_err = set_response_cert(auto_ssl_instance, domain, cert_der)
  if set_response_cert_err then
    ngx.log(ngx.ERR, "auto-ssl: failed to set certificate for ", domain, " - using fallback - ", set_response_cert_err)
    return
  end
end

local handler = function(auto_ssl_instance, ssl_options)
  local ok, err = pcall(do_ssl, auto_ssl_instance, ssl_options)
  if not ok then
    ngx.log(ngx.ERR, "auto-ssl: failed to run do_ssl: ", err)
  end
end

-- The module stays callable, but carries the cache helper for the renewal
-- job.
return setmetatable({ invalidate_der_cache = invalidate_der_cache }, {
  __call = function(_, ...)
    return handler(...)
  end,
})