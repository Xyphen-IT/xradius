-- Misbehaving steps, selected by User-Name.
local radius = require("radius")

local cases = {}

function cases.loop() while true do end end

function cases.pcall_loop()
  while true do pcall(function() while true do end end) end
end

function cases.sort_loop()
  table.sort({ 3, 2, 1 }, function(a, b) while true do end end)
end

function cases.memory()
  local t = {}
  for i = 1, 1e9 do t[i] = string.rep("x", 1024) .. i end
end

function cases.global() leaked = 1 end

function cases.error() error("boom") end

function cases.bad_rcode() return 42 end

function cases.sleep() time.sleep_ms(100) return "ok" end

function cases.fast() return "ok" end

-- Every lazy field and method of req, twice (the second read is cached).
function cases.fields(req)
  for _ = 1, 2 do
    assert(req.type == "Access-Request", req.type)
    assert(math.type(req.id) == "integer")
    assert(req.src_ip == "127.0.0.1", req.src_ip)
    assert(math.type(req.src_port) == "integer")
    assert(req.listener == "auth" and req.policy == "edge")
    assert(req.nas_type == nil)
    assert(req.client.name == "lab" and req.client.ip == "127.0.0.1" and #req.client.tags == 0)
    assert(req.request["User-Name"] == "fields")
    assert(req:deadline_remaining_ms() > 0)
    assert(req:check_password("nope") == false)
    req.log:info("fields ok")
    assert(req.unknown_field == nil)
  end
  req:defer(function() end)
  return "ok"
end

function cases.challenge(req)
  req.reply["State"] = "round-1"
  req.reply["Reply-Message"] = "enter code"
  req.control.response = "challenge"
  return "handled"
end

function cases.unknown_attr(req) req.reply["No-Such-Attribute"] = "x" end

function cases.read_only(req) req.request["User-Name"] = "x" end

local function dispatch(req)
  local f = cases[req.request["User-Name"]]
  if not f then return "notfound" end
  local rc = f(req)
  req.control.auth_type = "accept"
  return rc
end

return radius.policy {
  authorize = { dispatch },
  on_fail = "reject",
  init = function(ctx) assert(ctx.policy == "edge") end,
}
