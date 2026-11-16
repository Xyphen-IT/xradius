-- The static-users scenario of the core test suite, written as a Lua policy.
local radius = require("radius")
local vlans = require("lib.vlans")

local users = {
  ["aa:bb:cc:dd:ee:ff"] = { vlan = 120 },
  alice = { password = "wonderland" },
}

-- MACs seen by the notfound hook (deferred, after the reject was sent).
local reported = {}

local function authorize(req)
  if req.request["User-Name"] == "probe" then
    req.control.auth_type = "accept"
    local m = mac.parse(req.request["Calling-Station-Id"])
    req.reply["Reply-Message"] = reported[m] and "reported" or "not reported"
    return radius.OK
  end
  local u = users[req.vars.mac or req.request["User-Name"]]
  if not u then return radius.NOTFOUND end
  req.vars.user = u
  if u.password then req.control.cleartext_password = u.password end
  return radius.OK
end

local function report_unknown(req)
  time.sleep_ms(300)
  reported[req.vars.mac or "?"] = true
  return radius.OK
end

local function accounting(req)
  if req.request["Acct-Session-Id"] == "fail" then return radius.FAIL end
  return radius.OK
end

return radius.policy {
  preprocess = { radius.std.normalize_mac, radius.std.detect_mab },
  authorize = { authorize },
  authenticate = { mab = radius.auth.accept },
  post_auth = { vlans.assign },
  notfound = { report_unknown },
  accounting = { accounting },
}
