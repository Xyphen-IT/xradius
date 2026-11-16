-- EAP lab policy. Outer requests (EAP) are allowed; inner identities (PEAP/TTLS
-- phase 2, listener "eap-inner") need a known user and get a VLAN.
local radius = require("radius")
local nas = require("nas")

local users = { alice = { password = "wonderland", vlan = 100 },
                bob = { password = "builder", vlan = 200 } }

-- Users not listed above are looked up in LDAP and checked with a bind (TTLS-PAP).
local dir = ldap.client { url = "ldap://10.213.77.50", base = "ou=people,dc=lab,dc=local",
                          bind_dn = "cn=radius,dc=lab,dc=local", bind_password = "lab-radius-bind" }

-- Proxied requests may carry a realm (lab/config-edge); users are looked up without it.
local function user_name(req)
  return ((req.request["User-Name"] or ""):gsub("@.*$", ""))
end

local function authorize(req)
  local u = users[user_name(req)]
  if req.listener ~= "eap-inner" then
    -- EAP-MD5 needs the outer user's password; the TLS methods do not.
    if u then req.control.cleartext_password = u.password end
    return "ok"
  end
  if not u then
    local entry, err = dir:find("(uid=" .. ldap.escape(user_name(req)) .. ")", { "employeeType" })
    if err then req.log:error("LDAP: " .. tostring(err)) return "fail" end
    if not entry then return "notfound" end
    req.vars.dn = entry.dn
    req.control.auth_type = "ldap"
    req.vars.result = { vlan = entry.attrs.employeeType[1] == "staff" and 300 or 999 }
    return "ok"
  end
  req.control.cleartext_password = u.password
  req.vars.result = { vlan = u.vlan }
  return "ok"
end

local function ldap_bind(req)
  local ok = dir:authenticate(req.vars.dn, req.request["User-Password"] or "")
  return ok and "ok" or "reject"
end

return radius.policy {
  authorize = { authorize },
  authenticate = { ldap = ldap_bind },
  post_auth = { function(req) return nas.render(req) end },
}
