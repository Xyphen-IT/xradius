-- MS-CHAPv2 without EAP: cleartext password, NT hash, or ntlm_auth (winbind).
local radius = require("radius")

local function authorize(req)
  local u = req.request["User-Name"]
  if u == "carol" then req.control.cleartext_password = "secret1"
  elseif u == "dave" then req.control.nt_hash = config.dave_nt_hash
  elseif u == "erin" then
    req.control.auth_type = "ntlm_auth"
    req.control.ntlm_auth = config.ntlm_auth
    req.control.ntlm_domain = "LAB"
  else return "notfound" end
  return "ok"
end

return radius.policy { authorize = { authorize } }
