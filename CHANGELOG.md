# Changelog

All notable changes to `dist_guard` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2027-01-02

### Added

- Standalone single-node distribution policy and structured error boundaries (`DistGuard`, `DistGuard.Policy`, `DistGuard.Error`) for Elixir `~> 1.20` and Erlang/OTP `27–29` with zero external runtime dependencies.
- Release hardening, `Config.Provider` boot guards, and whole-line fenced `rel/` template management (`DistGuard.Release`, `DistGuard.ConfigProvider`, `mix dist_guard.init`) with IPv4/IPv6 `--bind-ip` support and `-proto_dist inet6_tcp` emission.
- Defense-in-depth `:kernel` distribution locking and synchronous OTP startup enforcement (`DistGuard.Runtime`) supporting `:fail_closed`, `:stop_distribution`, and `:report_only` violation actions.
- Cryptographic 256-bit Base64URL cookie generation, single-pass 32–255 byte ASCII/diversity validation, and prefixed SHA-2 (`:sha256`, `:sha384`, `:sha512`) constant-time digest primitives (`DistGuard.Cookie`, `DistGuard.Digest`).
- Side-effect-free ERTS distribution posture auditing with `-proto_dist` address-family checks, redacted cookie digests, and UTF-8 JSON output (`DistGuard.Audit`, `mix dist_guard.check`).

[Unreleased]: https://github.com/mesotron-dev/dist-guard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mesotron-dev/dist-guard/releases/tag/v0.1.0
