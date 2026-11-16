-- IPv4 pools in a FreeRADIUS-compatible radippool table: atomic and sticky.
--   local pools = require("ippool").new(pg.pool("radius"), { lease = 3600 })  -- load time
--   local ip, err = pools:allocate(req, "main")    -- in post_auth
--   pools:account(req)                             -- in the accounting stage
-- A subscriber gets its previous address back when it is free (pool_key, default
-- User-Name). Stop expires the lease but keeps the key, as FreeRADIUS does.
local radacct = require("radacct")
local M = {}
local P = {}
P.__index = P

function M.new(db, opts)
  opts = opts or {}
  local t = opts.table or "radippool"
  local p = setmetatable({ key = opts.key or "User-Name", lease = opts.lease or 3600 }, P)
  p.alloc = db:prepare([[
    WITH cte AS (
      SELECT id FROM ]] .. t .. [[
      WHERE pool_name = $1
        AND (expiry_time < localtimestamp OR (pool_key = $2 AND nasipaddress = $3))
      ORDER BY (pool_key = $2) DESC, expiry_time
      LIMIT 1 FOR UPDATE SKIP LOCKED)
    UPDATE ]] .. t .. [[ p SET nasipaddress = $3, pool_key = $2, callingstationid = $4,
      username = $5, expiry_time = localtimestamp + $6::bigint * interval '1 second'
    FROM cte WHERE p.id = cte.id
    RETURNING host(p.framedipaddress) AS ip]])
  p.exists = db:prepare("SELECT 1 AS x FROM " .. t .. " WHERE pool_name = $1 LIMIT 1")
  p.extend = db:prepare("UPDATE " .. t .. [[ SET expiry_time = localtimestamp + $3::bigint * interval '1 second'
    WHERE nasipaddress = $1 AND pool_key = $2]])
  p.release = db:prepare("UPDATE " .. t .. [[ SET expiry_time = localtimestamp - interval '1 second'
    WHERE nasipaddress = $1 AND pool_key = $2]])
  p.release_nas = db:prepare("UPDATE " .. t .. [[ SET expiry_time = localtimestamp - interval '1 second'
    WHERE nasipaddress = $1]])
  return p
end

function P:pool_key(req)
  return tostring(req.request[self.key] or "")
end

--- Leases an address from `pool`. Returns the address; or nil, err when the pool is
--- exhausted or the database unreachable; or nil, nil when no such pool exists here
--- (a pool on the NAS itself, to send as Framed-Pool).
function P:allocate(req, pool)
  local row, err = self.alloc:query_one(pool, self:pool_key(req), radacct.nas_ip(req),
    req.request["Calling-Station-Id"] or "", req.request["User-Name"] or "", self.lease)
  if err then return nil, err end
  if row then return row.ip end
  local known, err2 = self.exists:query_one(pool)
  if err2 then return nil, err2 end
  if not known then return nil, nil end
  return nil, "pool " .. pool .. " is exhausted"
end

--- Extends the lease on Start/Interim and expires it on Stop or a NAS restart.
function P:account(req)
  local status = req.request["Acct-Status-Type"]
  local nas = radacct.nas_ip(req)
  local _, err
  if status == "Start" or status == "Interim-Update" or status == "Alive" then
    _, err = self.extend:execute(nas, self:pool_key(req), self.lease)
  elseif status == "Stop" then
    _, err = self.release:execute(nas, self:pool_key(req))
  elseif status == "Accounting-On" or status == "Accounting-Off" then
    _, err = self.release_nas:execute(nas)
  end
  if err then
    req.log:error("ippool: " .. tostring(err))
    return "fail"
  end
  return "ok"
end

return M
