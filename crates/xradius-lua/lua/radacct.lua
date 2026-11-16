-- Accounting into a FreeRADIUS-compatible radacct table, and Simultaneous-Use counts.
--   local acct = require("radacct").new(pg.pool("radius"))   -- load time
--   acct:record(req)            -- in the accounting stage; returns "ok" or "fail"
--   acct:open_sessions(user)    -- sessions without a stop time
local M = {}
local A = {}
A.__index = A

local COLUMNS = [[acctsessionid, acctuniqueid, username, nasipaddress, nasportid, nasporttype,
  calledstationid, callingstationid, servicetype, framedprotocol, framedipaddress, class]]
local VALUES = "$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12"

function M.new(db, opts)
  opts = opts or {}
  local t = opts.table or "radacct"
  local a = setmetatable({}, A)
  a.start = db:prepare("INSERT INTO " .. t .. " (" .. COLUMNS .. [[, acctstarttime, acctupdatetime,
      acctsessiontime, acctinputoctets, acctoutputoctets)
    VALUES (]] .. VALUES .. [[, now(), now(), 0, 0, 0)
    ON CONFLICT (acctuniqueid) DO NOTHING]])
  -- Interim and Stop create the row when the Start was lost.
  a.update = db:prepare("INSERT INTO " .. t .. " (" .. COLUMNS .. [[, acctstarttime, acctupdatetime,
      acctsessiontime, acctinputoctets, acctoutputoctets)
    VALUES (]] .. VALUES .. [[, now() - $13::bigint * interval '1 second', now(), $13::bigint, $14::bigint, $15::bigint)
    ON CONFLICT (acctuniqueid) DO UPDATE SET acctupdatetime = now(),
      acctsessiontime = $13::bigint, acctinputoctets = $14::bigint, acctoutputoctets = $15::bigint,
      framedipaddress = COALESCE(EXCLUDED.framedipaddress, ]] .. t .. [[.framedipaddress)]])
  a.stop = db:prepare("INSERT INTO " .. t .. " (" .. COLUMNS .. [[, acctstarttime, acctupdatetime,
      acctstoptime, acctsessiontime, acctinputoctets, acctoutputoctets, acctterminatecause)
    VALUES (]] .. VALUES .. [[, now() - $13::bigint * interval '1 second', now(), now(), $13::bigint,
      $14::bigint, $15::bigint, $16)
    ON CONFLICT (acctuniqueid) DO UPDATE SET acctupdatetime = now(), acctstoptime = now(),
      acctsessiontime = $13::bigint, acctinputoctets = $14::bigint, acctoutputoctets = $15::bigint,
      acctterminatecause = $16]])
  a.nas_restart = db:prepare("UPDATE " .. t .. [[ SET acctstoptime = now(), acctupdatetime = now(),
      acctterminatecause = $2 WHERE nasipaddress = $1::inet AND acctstoptime IS NULL]])
  a.open = db:prepare("SELECT COUNT(*) AS n FROM " .. t .. " WHERE username = $1 AND acctstoptime IS NULL")
  return a
end

local function octets(req, low, high)
  return (req.request[high] or 0) * 4294967296 + (req.request[low] or 0)
end

--- NAS address as the session store and pools see it.
function M.nas_ip(req)
  return req.request["NAS-IP-Address"] or req.src_ip
end

local function unique_id(req)
  local r = req.request
  return crypto.md5(table.concat({
    r["User-Name"] or "", r["Acct-Session-Id"] or "", M.nas_ip(req), r["NAS-Identifier"] or "",
    r["NAS-Port-Id"] or "", tostring(r["NAS-Port"] or ""),
  }, ","))
end

function A:record(req)
  local r = req.request
  local status = r["Acct-Status-Type"]
  local nas = M.nas_ip(req)
  if status == "Accounting-On" or status == "Accounting-Off" then
    local _, err = self.nas_restart:execute(nas, "NAS-Reboot")
    if err then req.log:error("radacct: " .. tostring(err)) return "fail" end
    return "ok"
  end
  local args = {
    r["Acct-Session-Id"] or "", unique_id(req), r["User-Name"], nas, r["NAS-Port-Id"],
    r["NAS-Port-Type"], r["Called-Station-Id"], r["Calling-Station-Id"], r["Service-Type"],
    r["Framed-Protocol"], r["Framed-IP-Address"], r["Class"],
  }
  local q, n = self.start, 12
  if status == "Interim-Update" or status == "Alive" or status == "Stop" then
    args[13] = r["Acct-Session-Time"] or 0
    args[14] = octets(req, "Acct-Input-Octets", "Acct-Input-Gigawords")
    args[15] = octets(req, "Acct-Output-Octets", "Acct-Output-Gigawords")
    q, n = self.update, 15
    if status == "Stop" then
      args[16] = r["Acct-Terminate-Cause"]
      q, n = self.stop, 16
    end
  elseif status ~= "Start" then
    return "noop"
  end
  local _, err = q:execute(table.unpack(args, 1, n))
  if err then
    req.log:error("radacct: " .. tostring(err))
    return "fail"
  end
  return "ok"
end

function A:open_sessions(user)
  local row, err = self.open:query_one(user)
  if not row then return nil, err end
  return row.n
end

return M
