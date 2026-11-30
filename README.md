# xradius

A RADIUS server in Rust whose policy is scriptable in Lua, with async Lua libraries
for HTTP and caching, and ready-made presets (for example NetBox-driven MAC
authentication) for plug-and-play deployments.

Verified against multiple switches, Juniper EX4300, Huawei S6730, FS.com S3900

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

Enterprise Wi-Fi and wired 802.1X: `[eap]` with `methods` and a certificate enables
EAP-TLS, PEAP-MSCHAPv2 and TTLS; phase 2 runs the same policy with listener
`eap-inner`, so users can come from static tables, SQL, `ldap` or `ntlm_auth`.

Proxying and roaming: define upstreams as `[proxy.pool.<name>]` (UDP or
`transport = "radsec"`) and route with `preset = "proxy-realm"` or `proxy.send` in Lua.
A listener with `type = "radsec"` and a `tls` block accepts RADIUS over TLS. See
[lab/config-edge/xradius.toml](lab/config-edge/xradius.toml).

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
| `xradius-eap` | EAP server: MD5, TLS, PEAP, TTLS; no I/O |
| `xradius-lua` | Lua policy engine and stdlib |
| `xradiusd` | the server binary and CLI |
| `radbench` | load generator for `bench/` |

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Run against a local configuration with state in `./data` instead of `/var/lib/xradius`:
`xradiusd -c xradius.toml --state-dir ./data run` (or `XRADIUS_STATE_DIR=./data`).

Debian package (with [cargo-deb](https://github.com/kornelski/cargo-deb)):
`cargo build --release && cargo deb -p xradiusd --no-build`. The package installs the
binary, a systemd unit, the man pages `xradiusd(8)` and `xradius.toml(5)`, and an
annotated example configuration in `/usr/share/xradius/xradius.toml`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contributions and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Commercial support

Xyphen IT offers commercial support for xradius: deployment, integration with your
switches and NetBox, custom policies and presets, and support contracts. Contact
[consultancy@xyphen-it.nl](mailto:consultancy@xyphen-it.nl).

## License

Copyright © Innovation Harbor B.V. Developed by Xyphen IT B.V.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in xradius, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.
