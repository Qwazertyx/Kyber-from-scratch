# Contributing

Thanks for your interest! This is a learning project: clarity beats speed.

- Keep the code readable and commented with the "why"; cite the FIPS 203 algorithm number when
  implementing a step of the standard.
- Before opening a pull request, run:
  ```sh
  cargo fmt --all
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ./scripts/build-web.sh && node scripts/smoke-web.mjs   # if you touched the demo
  ```
- Do not add dependencies to the `mlkem` crate: writing everything from scratch is the point.
- Security reports: this code is explicitly not for production. Bugs that make it disagree with
  FIPS 203 are very welcome as issues.

By contributing you agree that your work is licensed under MIT OR Apache-2.0, like the project.
