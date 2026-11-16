-- EAP lab policy. Outer requests (EAP) are allowed; inner identities (PEAP/TTLS
-- phase 2, listener "eap-inner") need a known user and get a VLAN.
local radius = require("radius")
local nas = require("nas")

local users = { alice = { password = "wonderland", vlan = 100 },
                bob = { password = "builder", vlan = 200 } }

local function authorize(req)
  local u = users[req.request["User-Name"] or ""]
  if req.listener ~= "eap-inner" then
    -- EAP-MD5 needs the outer user's password; the TLS methods do not.
    if u then req.control.cleartext_password = u.password end
    return "ok"
  end
  if not u then return "notfound" end
  req.control.cleartext_password = u.password
  req.vars.result = { vlan = u.vlan }
  return "ok"
end

return radius.policy {
  authorize = { authorize },
  post_auth = { function(req) return nas.render(req) end },
}
