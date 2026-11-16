-- NAS profiles: render an abstract result into reply attributes for the switch type
-- in client.nas_type. A site can add or replace profiles:
--   require("nas").profiles.myvendor = { render = function(req, result) ... end }
--
-- result = { accept = true, vlan = 120 | "mgmt", session_timeout = 3600, reason = "..." }
local M = {}

-- RFC 3580: the switch puts the port untagged in this VLAN (ID, or name where the
-- switch supports that). All three attributes are needed; Huawei ignores partial sets.
local function rfc3580(req, r)
  if r.vlan == nil then return end
  req.reply["Tunnel-Type"] = "VLAN"
  req.reply["Tunnel-Medium-Type"] = "IEEE-802"
  req.reply["Tunnel-Private-Group-Id"] = tostring(r.vlan)
end

local function common(req, r)
  if r.session_timeout then
    req.reply["Session-Timeout"] = r.session_timeout
    req.reply["Termination-Action"] = "RADIUS-Request"
  end
end

local function standard(req, r)
  rfc3580(req, r)
  common(req, r)
end

M.profiles = {
  default = { render = standard },
  fs = { render = standard },        -- FS.com S3900: verify in the lab
  huawei = { render = standard },    -- VRP: VLAN ID as ASCII string
  juniper = { render = standard },   -- EX: VLAN ID or name; no RFC 4675 before Junos 20.4
}

local warned = {}

function M.profile(nas_type)
  local p = M.profiles[nas_type or "default"]
  if p then return p end
  if not warned[nas_type] then
    warned[nas_type] = true
    log.warn("no NAS profile " .. tostring(nas_type) .. "; using default (RFC 3580)")
  end
  return M.profiles.default
end

--- Renders `result` (default: req.vars.result) for the requesting switch.
function M.render(req, result)
  result = result or req.vars.result
  if not result then return "noop" end
  M.profile(req.client.nas_type).render(req, result)
  return "updated"
end

return M
