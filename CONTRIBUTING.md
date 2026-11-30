# Contributing to xradius

Bug reports, fixes, NAS profiles and presets are welcome.

## Issues

- **Bugs:** include the xradius version, the relevant part of your config (secrets
  removed), the switch model and firmware, and the log at `RUST_LOG=debug`. A packet
  capture (`tcpdump -w`) helps a lot for protocol problems.
- **Security problems:** do not open a public issue; see [SECURITY.md](SECURITY.md).
- **New features:** open an issue first so we can agree on the approach before you
  write the code.

## Pull requests

1. Fork, branch from `main`, keep one logical change per pull request.
2. Run the checks CI runs:

   ```sh
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

   For changes to the protocol, EAP or the listeners, also run the Docker lab
   (`./lab/run.sh`), which tests against FreeRADIUS' radclient and eapol_test.
3. Add tests for new behaviour and for the bug you fix.
4. Update the README or `packaging/xradius.toml` when you change configuration.

## Commit messages

```
(component): short summary in the imperative

Why the change is needed, if that is not obvious.
```

`component` is the crate or area: `proto`, `core`, `eap`, `lua`, `xradiusd`,
`radbench`, `lab`, `deps`, `ci`, `readme`.

## Switch support

A NAS profile or switch snippet is only marked as verified after it has been tested
against the real device. Please state the model and firmware version you tested with.

## Dependencies

New dependencies must pass `cargo deny check` (see [deny.toml](deny.toml)): permissive
licences only, no known advisories.

## Licence

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in xradius, as defined in the Apache-2.0 license, shall be dual licensed as
MIT OR Apache-2.0, without any additional terms or conditions.
