-- Runs the native and the Lua MAB detector on the same request and reports both.
local radius = require("radius")

local function outcome(detector, req)
  req.vars.mac, req.vars.mab, req.control.auth_type = nil, nil, nil
  local rc = detector(req)
  return table.concat({ rc, tostring(req.vars.mac), tostring(req.vars.mab),
    tostring(req.control.auth_type) }, ",")
end

local pairs_ = {
  mac = { radius.std.mab_detector(), radius.std.mab_detector { lua = true } },
  ignore = { radius.std.mab_detector { password = "ignore" },
             radius.std.mab_detector { password = "ignore", lua = true } },
}

local function compare(req)
  local mode = req.request["NAS-Identifier"] or "mac"
  local d = pairs_[mode]
  local native, lua = outcome(d[1], req), outcome(d[2], req)
  req.reply["Reply-Message"] = native .. "|" .. lua
  req.control.auth_type = "accept"
  return "ok"
end

return radius.policy { authorize = { compare } }
