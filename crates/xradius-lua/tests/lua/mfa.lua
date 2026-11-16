-- Password, then a one-time code in a second round (Access-Challenge + req.state).
local radius = require("radius")
local users = { alice = { password = "pw", secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } }

local function authorize(req)
  local u = users[req.request["User-Name"] or ""]
  if not u then return "notfound" end
  if req.state.stage == "otp" then
    if req.state.user ~= req.request["User-Name"] then return "reject" end
    if totp.verify(u.secret, req.request["User-Password"] or "") then
      req.control.auth_type = "accept"
      return "ok"
    end
    return "reject"
  end
  if req.request["User-Password"] ~= u.password then return "reject" end
  req.state.stage = "otp"
  req.state.user = req.request["User-Name"]
  req.reply["Reply-Message"] = "Enter your one-time code"
  req.control.response = "challenge"
  return "handled"
end

return radius.policy { authorize = { authorize } }
