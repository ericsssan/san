Fixture for `deps_e2e.rs` (`cargo san --deps`). The test copies this
directory to a temporary location and runs `cargo san --deps` in `app`.

- `app`: the workspace (one member). It has a san finding of its own, which
  dependency mode must not report.
- `unsafe-dep`: direct path dependency with unsafe code and a finding. Its
  build script fails if `SAN_E2E_SECRET` reaches it (the build environment
  must be scrubbed), and generates code into `OUT_DIR` that has a finding of
  its own (reported without a location, not counted as unsafe usage).
- `inner-dep`: transitive dependency (through `unsafe-dep`) with a finding;
  left out by `--direct`.
- `safe-dep`: direct dependency with `#![forbid(unsafe_code)]`.
- `pm`: proc-macro dependency with unsafe code (kind `build`).
