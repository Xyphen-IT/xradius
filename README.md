# xradius

A RADIUS server in Rust whose policy is scriptable in Lua, with async Lua libraries
for HTTP and caching, and ready-made presets (for example NetBox-driven MAC
authentication) for plug-and-play deployments.

Status: early development; not yet verified against real switches.

## Quick start: MAC authentication from NetBox

Requires NetBox 4.2 or newer (MAC address objects) and a read-only API token.

1. Tag the switches that may use the server in NetBox (default tag `xradius`), and
   give each a primary IP.
2. Assign each device's MAC address to its interface in NetBox, with the VLAN it
   belongs in as the interface's untagged VLAN.
3. Create the configuration; this asks for the URL and token, tests them, and
   generates the shared secret for the switches:

   ```sh
   xradiusd init
   xradiusd check
   ```

4. Configure the switches (`xradiusd snippet --nas fs|huawei|juniper --server <ip>`)
   with the secret from `/etc/xradius/secrets/switches`.
5. Try a MAC before touching a switch, then start:

   ```sh
   xradiusd test-auth --mac aa:bb:cc:dd:ee:ff --client <switch name in NetBox>
   systemctl start xradiusd
   ```

Known MACs are accepted with their VLAN; unknown MACs are rejected and can be
posted to a portal (`portal_webhook_url`). `monitor = true` accepts everything and
logs what would be rejected, for a safe rollout. Every option is in
[packaging/xradius.toml](packaging/xradius.toml).

## Operating

| Command | Purpose |
|---|---|
| `xradiusd run` | serve; SIGHUP (or `systemctl reload`) reloads policies and clients |
| `xradiusd check` | validate configuration, Lua and client sources |
| `xradiusd test` | run `*_test.lua` policy tests |
| `xradiusd test-auth` | one request through a policy, with the decision and reply |
| `xradiusd snippet` | switch configuration per NAS type |

ISPs: `freeradius-sql` reads an existing FreeRADIUS schema (radcheck/radreply/radacct,
radippool). `isp-pppoe` and `isp-ipoe-opt82` turn a subscriber from SQL or REST into
attributes for the BNG in `nas_type` (mikrotik, juniper, cisco, nokia, huawei, accel-ppp).
Databases are defined as `[pg.<name>]` with `dsn_file`.

Metrics: set `[observability] metrics_bind` for a Prometheus `/metrics` endpoint.

Registration flow: when a portal has linked an unknown MAC in NetBox, it calls
`POST /v1/endpoints/{mac}/reauth` on the control API (`[control]`). xradius forgets its
cached answer and sends a Disconnect-Request to the switch where the MAC was last
seen; the switch authenticates the MAC again and it is accepted with its VLAN.
Policies in Lua: `preset = "lua"` with `script = "..."`; see
[crates/xradius-lua/lua/presets/netbox_mab.lua](crates/xradius-lua/lua/presets/netbox_mab.lua)
for a complete example.

## Layout

| Crate | Purpose |
|---|---|
| `xradius-proto` | packet codec, dictionary, crypto; no I/O |
| `xradius-core` | listeners, clients, workers, policy pipeline |
| `xradius-lua` | Lua policy engine and stdlib |
| `xradiusd` | the server binary and CLI |

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Debian package (with [cargo-deb](https://github.com/kornelski/cargo-deb)):
`cargo build --release && cargo deb -p xradiusd --no-build`.

Developed by Xyphen IT B.V. Copyright © Innovation Harbor B.V. Licensed under MIT OR Apache-2.0.
