-- Preset "proxy-realm": forwards requests by the realm of the User-Name to
-- `[proxy.pool.<name>]` upstreams (roaming, eduroam-style hierarchies).
--
--   [policy.roaming]
--   preset = "proxy-realm"
--   [policy.roaming.realms."example.net"]
--   pool = "home"
--   strip = true                  # send "user" instead of "user@example.net"
--   accounting_copy = ["archive"] # extra pools that get a copy (not awaited)
--   [policy.roaming.realms."*.example.org"]   # the domain and its subdomains
--   pool = "partner"
--   [policy.roaming.realms."*"]   # anything else, including no realm
--   pool = "federation"
--
-- Realms are "user@realm" or "realm\user". Without a matching realm, access is
-- rejected and accounting is answered locally. An upstream that does not answer
-- fails the request (no reply), so the NAS retries or fails over itself.
-- Keep timeout_ms * (retries + 1) * servers below server.deadline_ms.
local radius = require("radius")

local SETTINGS = { realms = true }
local REALM_SETTINGS = { pool = true, strip = true, accounting_copy = true, accounting = true }

local function split(name)
  local user, realm = name:match("^(.*)@([^@]+)$")
  if user then return user, realm:lower() end
  realm, user = name:match("^([^\\]+)\\(.*)$")
  if realm then return user, realm:lower() end
  return name, nil
end

return function(cfg, name)
  for k in pairs(cfg) do
    if not SETTINGS[k] then error("unknown setting " .. k .. " for preset proxy-realm", 0) end
  end
  local exact, wild, default = {}, {}, nil
  for key, r in pairs(cfg.realms or {}) do
    if type(r) == "string" then r = { pool = r } end
    for k in pairs(r) do
      if not REALM_SETTINGS[k] then error("realm " .. key .. ": unknown setting " .. k, 0) end
    end
    if type(r.pool) ~= "string" then error("realm " .. key .. ": pool is required", 0) end
    r.accounting_copy = r.accounting_copy or {}
    key = key:lower()
    if key == "*" then
      default = r
    elseif key:sub(1, 2) == "*." then
      wild[#wild + 1] = { suffix = key:sub(3), route = r }
    else
      exact[key] = r
    end
  end
  -- Longest suffix first.
  table.sort(wild, function(a, b) return #a.suffix > #b.suffix end)

  local function route(realm)
    if realm then
      if exact[realm] then return exact[realm] end
      for _, w in ipairs(wild) do
        if realm == w.suffix or realm:sub(-#w.suffix - 1) == "." .. w.suffix then return w.route end
      end
    end
    return default
  end

  local function prepare(req)
    local name = req.request["User-Name"] or ""
    local user, realm = split(name)
    local r = route(realm)
    if not r then
      req.log:info("no route for realm " .. (realm or "(none)"))
      return nil
    end
    req.vars.realm = realm
    return r, { user_name = (r.strip and realm) and user or nil }
  end

  local function forward(req)
    local r, opts = prepare(req)
    if not r then return "reject" end
    local rc, err = proxy.send(r.pool, req, opts)
    if not rc then
      req.log:warn("pool " .. r.pool .. ": " .. tostring(err.message))
      return "fail"
    end
    return "handled"
  end

  local function account(req)
    local r, opts = prepare(req)
    if not r then return "ok" end
    for _, p in ipairs(r.accounting_copy) do
      proxy.send(p, req, { user_name = opts.user_name, detach = true })
    end
    if r.accounting == false then return "ok" end
    local rc, err = proxy.send(r.pool, req, opts)
    if not rc then
      req.log:warn("accounting, pool " .. r.pool .. ": " .. tostring(err.message))
      return "fail"
    end
    return "ok"
  end

  return radius.policy {
    on_fail = "drop",
    authorize = { forward },
    accounting = { account },
  }
end
