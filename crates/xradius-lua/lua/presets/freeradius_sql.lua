-- Preset "freeradius-sql": users and replies from an existing FreeRADIUS SQL schema
-- (radcheck, radreply, radusergroup, radgroupcheck, radgroupreply), accounting into
-- radacct, and optionally addresses from radippool.
--
--   [pg.radius]
--   dsn_file = "secrets/radius-dsn"
--   [policy.ppp]
--   preset = "freeradius-sql"
--   db = "radius"
--
-- Check items understood: Cleartext-Password, Auth-Type (Accept/Reject),
-- Simultaneous-Use, Pool-Name, and request comparisons with ==, !=, >, >=, <, <=.
-- Replies: := replaces, += adds, = adds when the attribute is not there yet. User
-- replies come first, then the replies of every group whose check items match.
local radius = require("radius")
local radacct = require("radacct")
local ippool = require("ippool")

local SETTINGS = { db = true, accounting = true, ippool = true, lease = true, pool_key = true }

local function compare(op, got, want)
  if op == "==" then return got ~= nil and tostring(got) == want end
  if op == "!=" then return got == nil or tostring(got) ~= want end
  local a, b = tonumber(got), tonumber(want)
  if a == nil or b == nil then return false end
  if op == ">" then return a > b end
  if op == ">=" then return a >= b end
  if op == "<" then return a < b end
  if op == "<=" then return a <= b end
  return nil
end

--- Applies check items to `ctl`; false when a comparison does not match.
local function checks(req, rows, ctl)
  for _, r in ipairs(rows) do
    local a, op, v = r.attribute, r.op, r.value
    if a == "Cleartext-Password" then ctl.password = v
    elseif a == "Auth-Type" then ctl.auth_type = v:lower()
    elseif a == "Simultaneous-Use" then ctl.simultaneous = tonumber(v)
    elseif a == "Pool-Name" then ctl.pool = v
    elseif op == ":=" or op == "=" or op == "+=" then
      ctl[a] = v
    else
      local ok, got = pcall(function() return req.request[a] end)
      local m = ok and compare(op, got, v)
      if m == nil then
        req.log:warn("radcheck: unsupported operator " .. op .. " for " .. a)
        return false
      end
      if not m then return false end
    end
  end
  return true
end

local function replies(req, rows)
  for _, r in ipairs(rows) do
    local ok, err = pcall(function()
      if r.op == ":=" then
        req.reply[r.attribute] = r.value
      elseif r.op == "+=" then
        req.reply:add(r.attribute, r.value)
      elseif req.reply:get(r.attribute) == nil then
        req.reply:add(r.attribute, r.value)
      end
    end)
    if not ok then req.log:warn("radreply " .. r.attribute .. ": " .. tostring(err)) end
  end
end

return function(cfg, name)
  for k in pairs(cfg) do
    if not SETTINGS[k] then error("unknown setting " .. k .. " for preset freeradius-sql", 0) end
  end
  local db = pg.pool(cfg.db or "radius")
  local q = {
    check = db:prepare("SELECT attribute, op, value FROM radcheck WHERE username = $1 ORDER BY id"),
    reply = db:prepare("SELECT attribute, op, value FROM radreply WHERE username = $1 ORDER BY id"),
    groups = db:prepare("SELECT groupname FROM radusergroup WHERE username = $1 ORDER BY priority"),
    gcheck = db:prepare("SELECT attribute, op, value FROM radgroupcheck WHERE groupname = $1 ORDER BY id"),
    greply = db:prepare("SELECT attribute, op, value FROM radgroupreply WHERE groupname = $1 ORDER BY id"),
  }
  local acct = cfg.accounting ~= false and radacct.new(db) or nil
  local pools = cfg.ippool ~= false and ippool.new(db, { lease = cfg.lease, key = cfg.pool_key }) or nil

  local function fetch(stmt, arg)
    local rows, err = stmt:query(arg)
    if not rows then error({ sql = err }, 0) end
    return rows
  end

  local function authorize(req)
    local user = req.request["User-Name"]
    if not user then return "reject" end
    local ok, res = pcall(function()
      local ctl = {}
      local own = fetch(q.check, user)
      local groups = fetch(q.groups, user)
      if #own == 0 and #groups == 0 then return "notfound" end
      if not checks(req, own, ctl) then return "reject" end
      replies(req, fetch(q.reply, user))
      for _, g in ipairs(groups) do
        local gctl = {}
        if checks(req, fetch(q.gcheck, g.groupname), gctl) then
          for k, v in pairs(gctl) do if ctl[k] == nil then ctl[k] = v end end
          replies(req, fetch(q.greply, g.groupname))
        end
      end
      req.vars.sql = ctl
      if ctl.auth_type == "reject" then return "reject" end
      if ctl.auth_type == "accept" then
        req.control.auth_type = "accept"
      elseif ctl.password then
        req.control.cleartext_password = ctl.password
      else
        return "reject"
      end
      return "ok"
    end)
    if ok then return res end
    req.log:error("freeradius-sql: " .. tostring(type(res) == "table" and res.sql or res))
    return "fail"
  end

  local function post_auth(req)
    local ctl = req.vars.sql or {}
    local user = req.request["User-Name"]
    if ctl.simultaneous and acct then
      local n, err = acct:open_sessions(user)
      if not n then
        req.log:error("Simultaneous-Use: " .. tostring(err))
        return "fail"
      end
      if n >= ctl.simultaneous then
        req.vars.reject_message = "Already logged in"
        req.log:info(user .. " has " .. n .. " open session(s), limit " .. ctl.simultaneous)
        return "reject"
      end
    end
    if ctl.pool and pools and req.reply["Framed-IP-Address"] == nil then
      local ip, err = pools:allocate(req, ctl.pool)
      if err then
        req.log:warn("ippool: " .. tostring(err))
        return "reject"
      end
      if ip then
        req.reply["Framed-IP-Address"] = ip
      else
        req.reply["Framed-Pool"] = ctl.pool
      end
    end
    return "ok"
  end

  local function accounting(req)
    local rc = acct and acct:record(req) or "noop"
    if rc == "fail" then return "fail" end
    if pools and pools:account(req) == "fail" then return "fail" end
    return "ok"
  end

  return radius.policy {
    authorize = { authorize },
    post_auth = { post_auth },
    reject = { radius.std.reject_message },
    accounting = { accounting },
  }
end
