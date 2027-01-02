# Security Policy

## Supported Versions

| Version | Elixir | Erlang/OTP | Supported |
| :--- | :--- | :--- | :--- |
| `0.1.x` | `~> 1.20` | `27 – 29` | Yes |

## Reporting a Vulnerability

Do not open public GitHub issues for suspected security vulnerabilities or bypasses.

Send a detailed report to **security@mesotron.dev** including:
1. Affected `dist_guard`, Elixir, and Erlang/OTP versions.
2. Minimal reproduction (`mix.exs`, `vm.args` / environment variables, and observed `DistGuard.Audit` output).
3. Impact assessment across build-time assembly, `Config.Provider`, or OTP boot enforcement.

We acknowledge reports within 48 hours and coordinate patches prior to public disclosure.
