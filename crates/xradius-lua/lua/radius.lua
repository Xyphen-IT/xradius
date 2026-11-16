-- Built-in module: policy constructor, return codes, combinators and standard steps.
local M = {}

M.OK, M.UPDATED, M.NOOP = "ok", "updated", "noop"
M.NOTFOUND, M.REJECT, M.FAIL, M.HANDLED = "notfound", "reject", "fail", "handled"

local stop = { reject = true, fail = true, handled = true }
local rank = { noop = 1, notfound = 2, ok = 3, updated = 4 }

local stages = {
  init = "function", preprocess = "list", authorize = "list", authenticate = "map",
  post_auth = "list", reject = "list", notfound = "list", accounting = "list",
  finally = "list", shutdown = "function", on_fail = "string", deadline_ms = "number",
}

local function as_list(name, v)
  if type(v) == "function" then return { v } end
  if type(v) ~= "table" then error(name .. ": expected a function or a list of functions", 3) end
  for i, f in ipairs(v) do
    if type(f) ~= "function" then error(name .. "[" .. i .. "]: expected a function", 3) end
  end
  return v
end

--- Validates and returns a policy table.
function M.policy(t)
  if type(t) ~= "table" then error("radius.policy expects a table", 2) end
  local p = {}
  for k, v in pairs(t) do
    local kind = stages[k]
    if kind == nil then error("unknown policy key " .. tostring(k), 2) end
    if kind == "list" then
      p[k] = as_list(k, v)
    elseif kind == "map" then
      if type(v) ~= "table" then error(k .. ": expected a table of authenticators", 2) end
      p[k] = v
    elseif type(v) ~= kind then
      error(k .. ": expected a " .. kind, 2)
    else
      p[k] = v
    end
  end
  if p.on_fail ~= nil and p.on_fail ~= "drop" and p.on_fail ~= "reject" then
    error("on_fail must be \"drop\" or \"reject\"", 2)
  end
  return p
end

--- Runs steps in order with the usual stage semantics; usable as a single step.
function M.chain(...)
  local steps = as_list("chain", { ... })
  return function(req)
    local result = "noop"
    for _, step in ipairs(steps) do
      local rc = step(req) or "noop"
      if stop[rc] then return rc end
      if (rank[rc] or 0) > rank[result] then result = rc end
    end
    return result
  end
end

--- Returns the first result that is not noop or notfound.
function M.first(...)
  local steps = as_list("first", { ... })
  return function(req)
    local last = "noop"
    for _, step in ipairs(steps) do
      local rc = step(req) or "noop"
      if rc ~= "noop" and rc ~= "notfound" then return rc end
      if rc == "notfound" then last = rc end
    end
    return last
  end
end

--- Tries the next step when one fails (or raises an error).
function M.redundant(...)
  local steps = as_list("redundant", { ... })
  return function(req)
    for _, step in ipairs(steps) do
      local ok, rc = pcall(step, req)
      if ok and rc ~= "fail" then return rc end
      if not ok then req.log:warn("redundant step failed: " .. tostring(rc)) end
    end
    return "fail"
  end
end

--- Runs step only when pred(req) is true.
function M.when(pred, step)
  return function(req)
    if pred(req) then return step(req) end
    return "noop"
  end
end

--- Logs how long step took.
function M.timed(name, step)
  return function(req)
    local t0 = time.monotonic_ms()
    local rc = step(req)
    req.log:debug(name .. " took " .. (time.monotonic_ms() - t0) .. " ms")
    return rc
  end
end

M.auth = {}

function M.auth.accept() return "ok" end

function M.auth.reject() return "reject" end

--- Checks User-Password or CHAP-Password against control.cleartext_password.
function M.auth.password(req)
  local pw = req.control.cleartext_password
  if pw == nil then return "reject" end
  if req:check_password(pw) then return "ok" end
  return "reject"
end

M.auth.pap = M.auth.password
M.auth.chap = M.auth.password
-- Native: EAP (MD5, TLS, PEAP, TTLS; needs [eap]), MS-CHAPv2 against
-- control.cleartext_password or control.nt_hash, and MS-CHAPv2 through Samba's
-- ntlm_auth (control.ntlm_auth, control.ntlm_domain).
M.auth.eap = _xradius.eap
M.auth.mschap = _xradius.mschap
M.auth.ntlm_auth = _xradius.ntlm_auth

M.std = {}

--- Sets vars.mac from Calling-Station-Id (or a MAC-shaped User-Name).
function M.std.normalize_mac(req)
  local m = mac.parse(req.request["Calling-Station-Id"] or "")
    or mac.parse(req.request["User-Name"] or "")
  if m then
    req.vars.mac = m
    return "updated"
  end
  return "noop"
end

--- Returns a step recognising MAC authentication bypass; it sets vars.mac, vars.mab
-- and control.auth_type = "mab". User-Name must be a MAC and match Calling-Station-Id
-- when present. opts.password: "mac" (default; a password, if sent, must be that MAC
-- in any notation) or "ignore".
function M.std.mab_detector(opts)
  local check_password = (opts and opts.password or "mac") == "mac"
  -- Native implementation of the function below (same rules, much cheaper).
  if _xradius and not (opts and opts.lua) then return _xradius.mab_detector(check_password) end
  return function(req)
    local user = mac.parse(req.request["User-Name"] or "")
    if not user then return "noop" end
    local station = req.request["Calling-Station-Id"]
    if station and mac.parse(station) ~= user then return "noop" end
    if check_password then
      local pw = req.request["User-Password"]
      if pw and mac.parse(pw) ~= user then return "noop" end
      if req.request["CHAP-Password"] and not (req:check_password(mac.format(user, "bare"))
          or req:check_password(mac.format(user, "dash")) or req:check_password(user)) then
        return "noop"
      end
    end
    req.vars.mac = user
    req.vars.mab = true
    if req.control.auth_type == nil then req.control.auth_type = "mab" end
    return "updated"
  end
end

M.std.detect_mab = M.std.mab_detector()

--- Adds a Reply-Message to rejects when vars.reject_message is set.
function M.std.reject_message(req)
  if req.vars.reject_message then
    req.reply["Reply-Message"] = req.vars.reject_message
    return "updated"
  end
  return "noop"
end

return M
