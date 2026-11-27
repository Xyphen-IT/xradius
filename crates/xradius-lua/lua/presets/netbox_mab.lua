-- Preset "netbox-mab": MAC authentication bypass against NetBox 4.2+.
--
--   [policy.mgmt]
--   preset = "netbox-mab"
--   url = "https://netbox.example.net"
--   token_file = "/etc/xradius/secrets/netbox"
--
-- Known MAC: accept, with the VLAN from the resolver (default: the untagged VLAN of
-- the interface the MAC is assigned to), rendered for the switch's nas_type.
-- Unknown MAC: reject; afterwards the MAC is recorded and optionally posted to a portal.
-- Rejects are not cached (cache_rejects = false): a device that is fixed in NetBox is
-- let in on its next attempt, such as replugging the cable. Accepts are cached (ttl).
local radius = require("radius")
local netbox = require("netbox")
local nas = require("nas")

local SETTINGS = {
  url = true, token = true, ca_file = true, tls_verify = true, timeout_ms = true,
  ttl = true, negative_ttl = true, stale_ttl = true, persist = true,
  breaker_failures = true, breaker_seconds = true,
  status = true, vlan_source = true, vlan_map_by = true, vlan_map = true,
  on_unavailable = true, fallback_vlan = true, monitor = true, password = true,
  session_timeout = true, portal_webhook_url = true, portal_token = true,
  portal_interval = true, cache_rejects = true,
}

local function vlan_resolver(cfg)
  local src = cfg.vlan_source or "untagged_vlan"
  if src == "untagged_vlan" then return netbox.resolve.untagged_vlan end
  if src == "none" then return function() end end
  local field = src:match("^custom_field:(.+)$")
  if field then return netbox.resolve.custom_field(field) end
  if src == "map" then
    assert(cfg.vlan_map_by and cfg.vlan_map, "vlan_source = \"map\" needs vlan_map_by and vlan_map")
    return netbox.resolve.map(cfg.vlan_map_by, cfg.vlan_map)
  end
  error("vlan_source must be untagged_vlan, custom_field:<name>, map or none")
end

return function(cfg, name)
  for k in pairs(cfg) do
    if not SETTINGS[k] then error("unknown setting " .. k .. " for preset netbox-mab", 0) end
  end
  local on_unavailable = cfg.on_unavailable or "drop"
  assert(on_unavailable == "drop" or on_unavailable == "reject" or on_unavailable == "accept_fallback",
    "on_unavailable must be drop, reject or accept_fallback")
  assert(on_unavailable ~= "accept_fallback" or cfg.fallback_vlan,
    "on_unavailable = \"accept_fallback\" needs fallback_vlan")
  local monitor = cfg.monitor == true

  local nb = netbox.client {
    url = cfg.url, token = cfg.token, ca_file = cfg.ca_file, tls_verify = cfg.tls_verify,
    timeout_ms = cfg.timeout_ms, ttl = cfg.ttl, negative_ttl = cfg.negative_ttl,
    stale_ttl = cfg.stale_ttl, persist = cfg.persist ~= false, cache_name = "netbox_mab_" .. name,
    breaker_failures = cfg.breaker_failures, breaker_seconds = cfg.breaker_seconds,
  }
  local resolve = netbox.resolve.first {
    netbox.resolve.require_assigned,
    netbox.resolve.status_in(cfg.status or { "active" }),
    netbox.resolve.interface_enabled,
    vlan_resolver(cfg),
    netbox.resolve.accept,
  }
  local endpoints = cache.new {
    name = "endpoints_" .. name, ttl = 30 * 86400, negative_ttl = 1, stale_ttl = 30 * 86400,
    persist = cfg.persist ~= false, max_entries = 100000,
  }
  local decisions = metrics.counter("mab_decisions_total", "MAB decisions", { "policy", "decision" })
  local portal = cfg.portal_webhook_url and http.client {
    timeout_ms = 3000,
    headers = cfg.portal_token and { Authorization = "Bearer " .. cfg.portal_token } or nil,
  }
  local portal_interval = cfg.portal_interval or 600

  local cache_rejects = cfg.cache_rejects == true

  local function decide(req, decision, result)
    req.vars.result = result
    decisions:inc({ policy = name, decision = decision })
    if not result.accept and not cache_rejects then nb:forget(req.vars.mac) end
    if monitor and not result.accept then
      req.log:info("monitor mode: would reject " .. req.vars.mac .. ": " .. tostring(result.reason))
      req.vars.result = { accept = true, reason = "monitor mode" }
    end
  end

  local function record_unknown(req)
    local mac = req.vars.mac
    if not mac then return "noop" end
    local now = time.now()
    local e = endpoints:get(mac) or { first_seen = now, count = 0 }
    e.last_seen, e.count = now, e.count + 1
    e.nas, e.nas_ip = req.client.name, req.client.ip
    e.nas_port_id = req.request["NAS-Port-Id"]
    if portal and (e.notified_at == nil or now - e.notified_at >= portal_interval) then
      local resp, perr = portal:post(cfg.portal_webhook_url, { json = {
        event = "unknown_mac", mac = mac, nas = e.nas, nas_ip = e.nas_ip,
        nas_port_id = e.nas_port_id, first_seen = e.first_seen, last_seen = now, count = e.count,
      } })
      if resp and resp.status < 300 then
        e.notified_at = now
      else
        req.log:warn("portal webhook failed for " .. mac .. ": " .. tostring(perr or resp.status))
      end
    end
    endpoints:set(mac, e)
    return "ok"
  end

  local function authorize(req)
    if not req.vars.mab then
      req.vars.result = { accept = false, reason = "not a MAC authentication request" }
      return "reject"
    end
    local ctx, status, err = nb:lookup_mac(req.vars.mac)
    req.vars.netbox_status = status
    if status == "error" then
      req.log:warn("NetBox unavailable for " .. req.vars.mac .. ": " .. tostring(err))
      if on_unavailable == "accept_fallback" then
        decide(req, "fallback", { accept = true, vlan = cfg.fallback_vlan, reason = "NetBox unavailable" })
        return "ok"
      end
      return on_unavailable == "reject" and "reject" or "fail"
    end
    if ctx == nil then
      decide(req, "unknown", { accept = false, reason = "MAC not in NetBox" })
      if monitor then
        req:defer(record_unknown)
        return "ok"
      end
      return "notfound"
    end
    req.vars.netbox = ctx
    if ctx.ambiguous then
      req.log:error("MAC " .. ctx.mac .. " exists more than once in NetBox: "
        .. table.concat(ctx.ambiguous, " "))
      decide(req, "ambiguous", { accept = false, reason = "MAC is ambiguous in NetBox" })
      return monitor and "ok" or "reject"
    end
    local result = resolve(ctx)
    result.session_timeout = result.session_timeout or cfg.session_timeout
    result.reauth = true
    decide(req, result.accept and "accept" or "reject", result)
    if not req.vars.result.accept then return "reject" end
    return "ok"
  end

  local function render(req)
    if monitor then return "noop" end
    return nas.render(req, req.vars.result)
  end

  local function log_decision(req)
    local r = req.vars.result
    if r and req.vars.mac then
      req.log:info(string.format("mab %s %s vlan=%s reason=%s netbox=%s", req.vars.mac,
        r.accept and "accept" or "reject", tostring(r.vlan), tostring(r.reason),
        tostring(req.vars.netbox_status)))
    end
  end

  return radius.policy {
    preprocess = { radius.std.mab_detector { password = cfg.password or "mac" } },
    authorize = { authorize },
    authenticate = { mab = radius.auth.accept },
    post_auth = { render },
    notfound = { record_unknown },
    finally = { log_decision },
    on_fail = "drop",
  }
end
