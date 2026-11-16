-- NAS profiles: render an abstract result into reply attributes for client.nas_type.
-- A site can add or replace profiles:
--   require("nas").profiles.myvendor = { render = function(req, result) ... end }
--
-- result fields (all optional):
--   vlan                     VLAN ID or name (switch access ports, RFC 3580)
--   ip, pool                 Framed-IP-Address, or a pool the NAS allocates from
--   ipv6_prefix              Delegated-IPv6-Prefix (DHCPv6-PD)
--   framed_ipv6_prefix       Framed-IPv6-Prefix (on the link)
--   rate = { up, down }      kbit/s (MikroTik, Huawei, accel-ppp)
--   qos_in, qos_out          policy names (Cisco, Juniper)
--   service                  Juniper service activation, e.g. "svc-100m(100000,20000)"
--   sla_profile, sub_profile Nokia profile names
--   address_list             MikroTik address list
--   session_timeout, idle_timeout, class
--   reauth = true            Termination-Action = RADIUS-Request with session_timeout
local M = {}

local warned = {}

local function warn_once(key, msg)
  if not warned[key] then
    warned[key] = true
    log.warn(msg)
  end
end

-- Sets an attribute; one the dictionary lacks is skipped with a warning, so a
-- missing vendor dictionary never fails a login.
local function put(req, name, value, add)
  local ok, err = pcall(function()
    if add then req.reply:add(name, value) else req.reply[name] = value end
  end)
  if not ok then
    warn_once(name, "cannot send " .. name .. ": " .. tostring(err)
      .. " (is the vendor dictionary loaded? see server.freeradius_dictionary)")
  end
end
M.put = put

local function vlan(req, r)
  if r.vlan == nil then return end
  put(req, "Tunnel-Type", "VLAN")
  put(req, "Tunnel-Medium-Type", "IEEE-802")
  put(req, "Tunnel-Private-Group-Id", tostring(r.vlan))
end

local function common(req, r)
  vlan(req, r)
  if r.ip then put(req, "Framed-IP-Address", r.ip)
  elseif r.pool then put(req, "Framed-Pool", r.pool) end
  if r.ipv6_prefix then put(req, "Delegated-IPv6-Prefix", r.ipv6_prefix) end
  if r.framed_ipv6_prefix then put(req, "Framed-IPv6-Prefix", r.framed_ipv6_prefix) end
  if r.session_timeout then
    put(req, "Session-Timeout", r.session_timeout)
    if r.reauth then put(req, "Termination-Action", "RADIUS-Request") end
  end
  if r.idle_timeout then put(req, "Idle-Timeout", r.idle_timeout) end
  if r.class then put(req, "Class", r.class) end
end

local function unrendered(req, r, fields, profile)
  for _, f in ipairs(fields) do
    if r[f] ~= nil then warn_once(profile .. f, "NAS profile " .. profile .. " does not render " .. f) end
  end
end

M.profiles = {
  default = { render = function(req, r) common(req, r) end },

  -- Switches doing MAB; verify FS in the lab.
  fs = { render = function(req, r) common(req, r) end },

  huawei = { render = function(req, r)
    common(req, r)
    if r.rate then  -- BNG: bit/s
      if r.rate.up then put(req, "Huawei-Input-Average-Rate", r.rate.up * 1000) end
      if r.rate.down then put(req, "Huawei-Output-Average-Rate", r.rate.down * 1000) end
    end
  end },

  mikrotik = { render = function(req, r)
    common(req, r)
    if r.rate then
      -- rx/tx as seen by the router: rx is the subscriber's upload.
      put(req, "Mikrotik-Rate-Limit", string.format("%dk/%dk", r.rate.up or 0, r.rate.down or 0))
    end
    if r.address_list then put(req, "Mikrotik-Address-List", r.address_list) end
  end },

  cisco = { render = function(req, r)
    common(req, r)
    if r.qos_in then put(req, "Cisco-AVPair", "ip:sub-qos-policy-in=" .. r.qos_in, true) end
    if r.qos_out then put(req, "Cisco-AVPair", "ip:sub-qos-policy-out=" .. r.qos_out, true) end
    unrendered(req, r, { "rate" }, "cisco")
  end },

  juniper = { render = function(req, r)
    common(req, r)
    if r.qos_in then put(req, "ERX-Ingress-Policy-Name", r.qos_in) end
    if r.qos_out then put(req, "ERX-Egress-Policy-Name", r.qos_out) end
    if r.service then put(req, "ERX-Service-Activate:1", r.service) end
    unrendered(req, r, { "rate" }, "juniper")
  end },

  nokia = { render = function(req, r)
    common(req, r)
    if r.sla_profile then put(req, "Alc-SLA-Prof-Str", r.sla_profile) end
    if r.sub_profile then put(req, "Alc-Subsc-Prof-Str", r.sub_profile) end
    unrendered(req, r, { "rate" }, "nokia")
  end },

  ["accel-ppp"] = { render = function(req, r)
    common(req, r)
    -- accel-ppp [shaper] with attr=Filter-Id: "down/up" in kbit/s.
    if r.rate then put(req, "Filter-Id", string.format("%d/%d", r.rate.down or 0, r.rate.up or 0)) end
  end },
}
M.profiles.junos = M.profiles.juniper

function M.profile(nas_type)
  local p = M.profiles[nas_type or "default"]
  if p then return p end
  warn_once("profile" .. tostring(nas_type),
    "no NAS profile " .. tostring(nas_type) .. "; using default")
  return M.profiles.default
end

--- Renders `result` (default: req.vars.result) for the requesting NAS.
function M.render(req, result)
  result = result or req.vars.result
  if not result then return "noop" end
  M.profile(req.client.nas_type).render(req, result)
  return "updated"
end

return M
