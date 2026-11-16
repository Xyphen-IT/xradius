-- Preset "static-mab": MAC authentication from a list in the configuration or a file.
--
--   [policy.lab]
--   preset = "static-mab"
--   macs = { "aa:bb:cc:dd:ee:ff" = 120, "00-11-22-33-44-55" = "voice", "aabb.ccdd.0001" = true }
--   macs_file = "macs.csv"   # instead: one "mac,vlan" per line (vlan optional), # comments
--   default = "reject"       # or "accept" (unknown MACs, without VLAN)
--
-- A VLAN of true accepts without VLAN; false rejects explicitly.
local radius = require("radius")
local nas = require("nas")

local SETTINGS = { macs = true, default = true, password = true, session_timeout = true, monitor = true }

local function parse_csv(text)
  local out, n = {}, 0
  for line in (text .. "\n"):gmatch("([^\n]*)\n") do
    n = n + 1
    line = line:gsub("#.*$", ""):gsub("^%s+", ""):gsub("%s+$", "")
    if line ~= "" then
      local m, v = line:match("^([^,;%s]+)%s*[,;]?%s*(.-)$")
      if not mac.parse(m or "") then error("macs_file line " .. n .. ": not a MAC: " .. tostring(m), 0) end
      out[m] = (v == "" and true) or tonumber(v) or v
    end
  end
  return out
end

return function(cfg, name)
  for k in pairs(cfg) do
    if not SETTINGS[k] then error("unknown setting " .. k .. " for preset static-mab", 0) end
  end
  local raw = cfg.macs or {}
  if type(raw) == "string" then raw = parse_csv(raw) end
  local table_ = {}
  for m, v in pairs(raw) do
    local key = mac.parse(m)
    if not key then error("macs: not a MAC: " .. m, 0) end
    table_[key] = v
  end
  local default = cfg.default or "reject"
  assert(default == "reject" or default == "accept", "default must be reject or accept")
  local monitor = cfg.monitor == true

  local function authorize(req)
    if not req.vars.mab then return "reject" end
    local v = table_[req.vars.mac]
    if v == nil then
      if default == "accept" or monitor then
        req.vars.result = { accept = true, reason = "default accept" }
        return "ok"
      end
      return "notfound"
    end
    if v == false and not monitor then return "reject" end
    req.vars.result = {
      accept = true,
      vlan = (v ~= true and v ~= false and not monitor) and v or nil,
      session_timeout = cfg.session_timeout,
      reauth = true,
      reason = "listed",
    }
    return "ok"
  end

  return radius.policy {
    preprocess = { radius.std.mab_detector { password = cfg.password or "mac" } },
    authorize = { authorize },
    authenticate = { mab = radius.auth.accept },
    post_auth = { function(req) return nas.render(req) end },
  }
end
