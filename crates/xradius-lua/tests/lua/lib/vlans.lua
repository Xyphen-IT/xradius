local M = {}

-- RFC 3580 VLAN assignment from vars.user.vlan.
function M.assign(req)
  local u = req.vars.user
  if not (u and u.vlan) then return "noop" end
  req.reply:add("Tunnel-Type", "VLAN", { tag = 1 })
  req.reply["Tunnel-Medium-Type:1"] = "IEEE-802"
  req.reply["Tunnel-Private-Group-Id:1"] = tostring(u.vlan)
  return "updated"
end

return M
