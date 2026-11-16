-- Looks users up over HTTP through a shared cache; Reply-Message carries the cache status.
local radius = require("radius")

local up = http.client { base_url = config.stub, timeout_ms = 2000 }
local strict = http.client { base_url = config.stub, timeout_ms = 100, max_body = 64 }
local users = cache.new {
  name = config.cache_name, ttl = config.ttl or 300, negative_ttl = 60, stale_ttl = 60,
}
local lookups = metrics.counter("test_upstream_lookups_total", "Upstream lookups", { "status" })

local function load(key)
  local resp, err = up:get("/user", { query = { key = key } })
  if not resp then return nil, err end
  if resp.status == 404 then return nil end
  if resp.status ~= 200 then return nil, "status " .. resp.status end
  return resp:json()
end

local probes = {
  timeout = function() return strict:get("/slow") end,
  big = function() return strict:get("/big") end,
  refused = function() return strict:get("http://127.0.0.1:1/") end,
  runtime_client = function() return http.client {} end,
}

local function authorize(req)
  local user = req.request["User-Name"]
  req.control.auth_type = "accept"
  local probe = probes[user]
  if probe then
    local resp, err = probe()
    req.reply["Reply-Message"] = resp and "ok" or err.kind
    return "ok"
  end
  local v, status = users:fetch(user, load)
  lookups:inc({ status = status })
  req.reply["Reply-Message"] = status
  if status == "error" then return "fail" end
  if v then req.reply["Tunnel-Private-Group-Id"] = tostring(v.vlan) end
  return "ok"
end

return radius.policy { authorize = { authorize } }
