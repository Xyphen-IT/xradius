# xradius

A RADIUS server in Rust whose policy is scriptable in Lua, with async Lua libraries
for HTTP, PostgreSQL and caching, and ready-made presets (for example NetBox-driven
MAC authentication) for plug-and-play deployments.

Status: early development.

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

Developed by Xyphen IT B.V. Copyright © Innovation Harbor B.V. Licensed under MIT OR Apache-2.0.
