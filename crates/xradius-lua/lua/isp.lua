-- Shared logic of the ISP presets: a subscriber (from SQL or REST) becomes an abstract
-- result that the NAS profile renders per vendor.
--
-- Subscriber fields (SQL columns or JSON keys; NULL/absent = not set):
--   password (PPPoE), enabled (default true), rate_up, rate_down (kbit/s), pool, ip,
--   ipv6_prefix, framed_ipv6_prefix, session_timeout, idle_timeout, class, qos_in,
--   qos_out, service, sla_profile, sub_profile, address_list, vlan
local radius = require("radius")
local nas = require("nas")
local radacct = require("radacct")
local ippool = require("ippool")

local M = {}

local FIELDS = { "pool", "ip", "ipv6_prefix", "framed_ipv6_prefix", "session_timeout", "idle_timeout",
  "class", "qos_in", "qos_out", "service", "sla_profile", "sub_profile", "address_list", "vlan" }

local COMMON = { db = true, subscriber_query = true, url = true, token = true, suspended = true,
  ippool_db = true, accounting_db = true, simultaneous_use = true, lease = true, timeout_ms = true }

local function nn(v)
  if v == json.null then return nil end
  return v
end

--- Abstract result from a subscriber record (a plain table, already looked up).
function M.result(s)
  local r = { accept = true }
  for _, f in ipairs(FIELDS) do r[f] = nn(s[f]) end
  local up, down = nn(s.rate_up), nn(s.rate_down)
  if up or down then r.rate = { up = up, down = down } end
  return r
end

local function overlay(base, extra)
  local r = {}
  for k, v in pairs(base) do r[k] = v end
  for k, v in pairs(extra or {}) do r[k] = v end
  if extra and (extra.rate_up or extra.rate_down) then
    r.rate = { up = extra.rate_up, down = extra.rate_down }
  end
  return r
end

--- Subscriber source: function(key) -> record | nil (unknown) | nil, err
local function source(cfg)
  if cfg.subscriber_query then
    assert(cfg.db, "subscriber_query needs db (a [pg.<name>] pool)")
    local q = pg.pool(cfg.db):prepare(cfg.subscriber_query)
    return function(key)
      local row, err = q:query_one(key)
      if err then return nil, err end
      return row
    end
  end
  assert(cfg.url, "set subscriber_query (with db) or url")
  local client = http.client {
    timeout_ms = cfg.timeout_ms or 1500,
    headers = cfg.token and { Authorization = "Bearer " .. cfg.token } or nil,
  }
  return function(key)
    local url = cfg.url:gsub("{key}", (key:gsub("[^%w%-%._~]", function(c)
      return string.format("%%%02X", c:byte())
    end)))
    local resp, err = client:get(url)
    if not resp then return nil, err end
    if resp.status == 404 then return nil end
    if resp.status ~= 200 then return nil, "HTTP " .. resp.status end
    return resp:json()
  end
end

--- Builds a preset. kind = "pppoe" (User-Name + password) or "ipoe" (line ID, no password).
function M.preset(kind, extra_settings)
  return function(cfg, name)
    for k in pairs(cfg) do
      if not COMMON[k] and not (extra_settings or {})[k] then
        error("unknown setting " .. k .. " for preset isp-" .. kind, 0)
      end
    end
    local lookup = source(cfg)
    local pools = cfg.ippool_db and ippool.new(pg.pool(cfg.ippool_db), { lease = cfg.lease }) or nil
    local acct = cfg.accounting_db and radacct.new(pg.pool(cfg.accounting_db)) or nil
    assert(not cfg.simultaneous_use or acct, "simultaneous_use needs accounting_db")

    local function key_of(req)
      if kind == "pppoe" then return req.request["User-Name"] end
      local r = req.request
      local id = ({
        circuit = r["ADSL-Agent-Circuit-Id"],
        remote = r["ADSL-Agent-Remote-Id"],
        both = r["ADSL-Agent-Circuit-Id"] and r["ADSL-Agent-Remote-Id"]
          and (r["ADSL-Agent-Circuit-Id"] .. "|" .. r["ADSL-Agent-Remote-Id"]),
      })[cfg.line_id or "circuit"]
      if not id and cfg.mac_fallback then id = mac.parse(r["Calling-Station-Id"] or r["User-Name"] or "") end
      return id
    end

    local function authorize(req)
      local key = key_of(req)
      if not key then
        req.log:info("no subscriber key in the request")
        return "reject"
      end
      req.vars.key = key
      local s, err = lookup(key)
      if err then
        req.log:error("subscriber lookup for " .. key .. ": " .. tostring(err))
        return "fail"
      end
      if not s then
        if kind == "ipoe" and cfg.unknown then
          req.vars.result = overlay({ accept = true }, cfg.unknown)
          req.control.auth_type = "accept"
          return "ok"
        end
        return "notfound"
      end
      local r = M.result(s)
      if nn(s.enabled) == false then
        if not cfg.suspended then return "reject" end
        r = overlay(r, cfg.suspended)
        r.ip = nil
      end
      req.vars.result = r
      if kind == "ipoe" then
        req.control.auth_type = "accept"
      else
        local pw = nn(s.password)
        if not pw then return "reject" end
        req.control.cleartext_password = pw
      end
      return "ok"
    end

    local function post_auth(req)
      local r = req.vars.result
      if cfg.simultaneous_use and kind == "pppoe" then
        local n, err = acct:open_sessions(req.request["User-Name"])
        if not n then
          req.log:error("Simultaneous-Use: " .. tostring(err))
          return "fail"
        end
        if n >= cfg.simultaneous_use then
          req.vars.reject_message = "Already logged in"
          return "reject"
        end
      end
      if pools and r.pool and not r.ip then
        local ip, err = pools:allocate(req, r.pool)
        if err then
          req.log:warn("ippool: " .. tostring(err))
          return "reject"
        end
        r.ip = ip  -- nil: not a server-side pool; the NAS allocates (Framed-Pool)
      end
      return nas.render(req, r)
    end

    local function accounting(req)
      if acct and acct:record(req) == "fail" then return "fail" end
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
end

return M
