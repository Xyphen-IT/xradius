-- NetBox 4.2+ client for MAC lookups, with cache, circuit breaker and resolvers.
--
--   local nb = netbox.client { url = ..., token = ... }   -- at load time
--   local ctx, status, err = nb:lookup_mac("aa:bb:cc:dd:ee:ff")
--   ctx = { mac, interface = {...}, device = {...} | virtual_machine = {...} }
--   status: hit | miss | negative | stale | error (see cache)
local M = {}

local null = json.null

local function nn(v)
  if v == null then return nil end
  return v
end

local function value(o)
  o = nn(o)
  if type(o) == "table" then return nn(o.value) end
  return o
end

local function brief(o)
  o = nn(o)
  if type(o) ~= "table" then return nil end
  return { id = o.id, name = nn(o.name), slug = nn(o.slug) }
end

local function tag_slugs(tags)
  local out = {}
  for _, t in ipairs(nn(tags) or {}) do out[#out + 1] = t.slug end
  return out
end

local function trim_interface(i)
  local v = nn(i.untagged_vlan)
  return {
    id = i.id,
    name = i.name,
    enabled = i.enabled,
    mode = value(i.mode),
    untagged_vlan = v and { id = v.id, vid = v.vid, name = nn(v.name) } or nil,
    custom_fields = nn(i.custom_fields),
    tags = tag_slugs(i.tags),
    device_id = nn(i.device) and i.device.id or nil,
    vm_id = nn(i.virtual_machine) and i.virtual_machine.id or nil,
  }
end

local function trim_host(d)
  return {
    id = d.id,
    name = nn(d.name),
    status = value(d.status),
    role = brief(d.role),
    tenant = brief(d.tenant),
    site = brief(d.site),
    platform = brief(d.platform),
    custom_fields = nn(d.custom_fields),
    tags = tag_slugs(d.tags),
  }
end

local Client = {}
Client.__index = Client

--- Creates a client. Options: url, token, ca_file, tls_verify, timeout_ms,
--- ttl, negative_ttl, stale_ttl, persist, cache_name, breaker_failures, breaker_seconds.
function M.client(o)
  assert(type(o.url) == "string", "netbox: url is required")
  assert(type(o.token) == "string" and o.token ~= "", "netbox: token is required (use token_file)")
  -- NetBox 4.5+ v2 tokens are bearer tokens; v1 tokens use the Token scheme.
  local auth = o.token:match("^nbt_") and ("Bearer " .. o.token) or ("Token " .. o.token)
  local c = setmetatable({}, Client)
  c.http = http.client {
    base_url = o.url,
    headers = { Authorization = auth, Accept = "application/json" },
    timeout_ms = o.timeout_ms or 1500,
    connect_timeout_ms = 1000,
    ca_file = o.ca_file,
    tls_verify = o.tls_verify,
    max_body = 4 * 1024 * 1024,
  }
  c.cache = cache.new {
    name = o.cache_name or "netbox_mac",
    ttl = o.ttl or 300,
    negative_ttl = o.negative_ttl or 60,
    stale_ttl = o.stale_ttl or 7 * 86400,
    persist = o.persist,
    max_entries = 200000,
  }
  c.threshold = o.breaker_failures or 5
  c.open_ms = (o.breaker_seconds or 10) * 1000
  c.failures, c.open_until = 0, 0
  c.requests = metrics.counter("netbox_requests_total", "NetBox API requests", { "result" })
  c.latency = metrics.histogram("netbox_request_seconds", "NetBox API request latency")
  return c
end

--- GET returning the decoded body, nil for 404, or nil, err.
function Client:get(path, query)
  local now = time.monotonic_ms()
  if now < self.open_until then
    self.requests:inc({ result = "skipped" })
    return nil, "circuit open after repeated NetBox failures"
  end
  local resp, err = self.http:get(path, { query = query })
  self.latency:observe((time.monotonic_ms() - now) / 1000)
  if resp and resp.status == 200 then
    self.failures = 0
    self.requests:inc({ result = "ok" })
    return resp:json()
  end
  if resp and resp.status == 404 then
    self.failures = 0
    self.requests:inc({ result = "not_found" })
    return nil
  end
  local msg = err and tostring(err) or ("HTTP " .. resp.status .. " for " .. path)
  self.requests:inc({ result = "error" })
  self.failures = self.failures + 1
  if self.failures >= self.threshold then
    self.open_until = now + self.open_ms
    log.warn("NetBox failed " .. self.failures .. " times in a row; skipping it for "
      .. (self.open_ms / 1000) .. " s: " .. msg)
  end
  return nil, msg
end

local function must(v, err, what)
  if v == nil then error({ netbox = err or ((what or "object") .. " not found") }, 0) end
  return v
end

--- Uncached lookup: MAC object, then its interface and that interface's host.
function Client:load_mac(mac)
  local ok, result = pcall(function()
    local data, err = self:get("/api/dcim/mac-addresses/", { mac_address = mac, limit = 2 })
    must(data, err, "/api/dcim/mac-addresses/ (NetBox 4.2+ is required)")
    local results = data.results or {}
    if #results == 0 then return nil end
    if #results > 1 then
      return { mac = mac, ambiguous = { results[1].url, results[2].url } }
    end
    local m = results[1]
    local ctx = { mac = mac, mac_id = m.id }
    local kind, id = nn(m.assigned_object_type), nn(m.assigned_object_id)
    if kind == "dcim.interface" then
      local i = must(self:get("/api/dcim/interfaces/" .. id .. "/"))
      ctx.interface = trim_interface(i)
      ctx.device = trim_host(must(self:get("/api/dcim/devices/" .. ctx.interface.device_id .. "/")))
    elseif kind == "virtualization.vminterface" then
      local i = must(self:get("/api/virtualization/interfaces/" .. id .. "/"))
      ctx.interface = trim_interface(i)
      ctx.virtual_machine = trim_host(must(self:get(
        "/api/virtualization/virtual-machines/" .. ctx.interface.vm_id .. "/")))
    end
    return ctx
  end)
  if ok then return result end
  if type(result) == "table" and result.netbox then return nil, result.netbox end
  error(result, 0)
end

function Client:lookup_mac(mac)
  return self.cache:fetch(mac, function(key) return self:load_mac(key) end)
end

--- Drops the cached answer for a MAC, so the next lookup asks NetBox again.
function Client:forget(mac)
  self.cache:delete(mac)
end

-- Resolvers: function(ctx) -> { accept, vlan, reason } or nil (no opinion).
local R = {}
M.resolve = R

local function host(ctx) return ctx.device or ctx.virtual_machine end

function R.first(list)
  return function(ctx)
    for _, r in ipairs(list) do
      local x = r(ctx)
      if x then return x end
    end
  end
end

function R.require_assigned(ctx)
  if not ctx.interface then return { accept = false, reason = "MAC is not assigned to an interface" } end
end

function R.status_in(list)
  local allowed = {}
  for _, s in ipairs(list) do allowed[s] = true end
  return function(ctx)
    local h = host(ctx)
    if h and h.status and not allowed[h.status] then
      return { accept = false, reason = "status of " .. tostring(h.name) .. " is " .. h.status }
    end
  end
end

function R.interface_enabled(ctx)
  if ctx.interface and ctx.interface.enabled == false then
    return { accept = false, reason = "interface " .. ctx.interface.name .. " is disabled in NetBox" }
  end
end

function R.untagged_vlan(ctx)
  local v = ctx.interface and ctx.interface.untagged_vlan
  if v then return { accept = true, vlan = v.vid, reason = "untagged VLAN of " .. ctx.interface.name } end
end

--- VLAN from a custom field on the interface, else on its host. The field may hold
--- a VLAN ID, a name, or a VLAN object.
function R.custom_field(name)
  return function(ctx)
    for _, o in ipairs({ ctx.interface or {}, host(ctx) or {} }) do
      local v = o.custom_fields and nn(o.custom_fields[name])
      if v ~= nil then
        if type(v) == "table" then v = nn(v.vid) or nn(v.name) end
        return { accept = true, vlan = v, reason = "custom field " .. name }
      end
    end
  end
end

--- Maps role, tenant, site or platform (slug) of the host to a VLAN; false rejects.
function R.map(by, tbl)
  return function(ctx)
    local h = host(ctx)
    local o = h and h[by]
    local v = o and tbl[o.slug]
    if v == false then return { accept = false, reason = by .. " " .. o.slug .. " is not allowed" } end
    if v ~= nil then return { accept = true, vlan = v, reason = by .. " " .. o.slug } end
  end
end

function R.accept() return { accept = true, reason = "known MAC" } end

M.default_resolver = R.first {
  R.require_assigned, R.status_in { "active" }, R.interface_enabled, R.untagged_vlan, R.accept,
}

return M
