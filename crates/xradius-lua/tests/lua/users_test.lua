test("known MAC gets VLAN 120", function()
  local r = request("users", {
    ["User-Name"] = "aabbccddeeff",
    ["User-Password"] = "aabbccddeeff",
    ["Calling-Station-Id"] = "AA-BB-CC-DD-EE-FF",
  }, { client = { name = "sw1", nas_type = "fs" } })
  assert(r.code == "Access-Accept", r.code)
  assert(r.reply["Tunnel-Private-Group-Id"] == "120")
  assert(r.reply["Tunnel-Type"] == "VLAN")
  assert(r.reply_all[1].tag == 1)
end)

test("MAB with mismatching Calling-Station-Id is not MAB", function()
  local r = request("users", {
    ["User-Name"] = "aabbccddeeff",
    ["Calling-Station-Id"] = "00-00-00-00-00-01",
  })
  assert(r.code == "Access-Reject", r.code)
end)

test("PAP user", function()
  assert(request("users", { ["User-Name"] = "alice", ["User-Password"] = "wonderland" }).code == "Access-Accept")
  assert(request("users", { ["User-Name"] = "alice", ["User-Password"] = "x" }).code == "Access-Reject")
end)

test("unknown MAC is rejected without reply attributes", function()
  local r = request("users", { ["User-Name"] = "001122334455" })
  assert(r.code == "Access-Reject", r.code)
  assert(#r.reply_all == 0)
end)

test("accounting is acknowledged unless storing fails", function()
  local ok = request("users", { ["Acct-Status-Type"] = "Start", ["Acct-Session-Id"] = "s1" })
  assert(ok.code == "Accounting-Response", ok.code)
  local bad = request("users", { ["Acct-Status-Type"] = "Start", ["Acct-Session-Id"] = "fail" })
  assert(bad.code == "drop", bad.code)
end)
