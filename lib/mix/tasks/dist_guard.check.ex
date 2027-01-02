defmodule Mix.Tasks.DistGuard.Check do
  @shortdoc "Audits live VM posture and rel/ templates against standalone lockdown policy"
  @moduledoc """
  Performs a read-only inspection of live BEAM single-node security posture,
  `rel/` release hardening templates, and optional `mix.exs` release
  configuration, emitting UTF-8 text or JSON (`--format json`).

  Unlike `DistGuard.enforce/2`, this task does not mutate `:kernel` application
  environment settings or start the `:dist_guard` OTP application.

  ## Switches

    * `--format` - `"text"` (default) or `"json"`.
    * `--rel-dir` - path to release templates directory (default: `"rel"`).
    * `--bind-ip` - allowed IPv4 or IPv6 bind address (repeatable) used for
      runtime auditing and `rel/` template verification.
    * `--skip-rel` - skips verifying `rel/env.sh.eex` and `rel/vm.args.eex`.
    * `--strict` - requires boot-time ERTS flags (`-start_epmd false`,
      `-kernel connect_all false`, `-kernel dist_auto_connect never`, and
      explicit `inet_dist_use_interface`).
    * `--validate-cookie` - validates active VM or `RELEASE_COOKIE` entropy
      (`>= 32` bytes, `<= 255` bytes, shell/atom-safe characters, byte diversity).
    * `--check-releases` - verifies `mix.exs` `releases` configure
      `{DistGuard.ConfigProvider, opts}` (and `&DistGuard.Release.assemble/1`
      when `--skip-rel` is passed).

  ## Examples

      mix dist_guard.check
      mix dist_guard.check --strict --check-releases
      mix dist_guard.check --format json --skip-rel
  """
  use Mix.Task

  alias DistGuard.Audit
  alias DistGuard.Release
  alias Mix.Project

  @requirements ["app.config"]

  @switches [
    bind_ip: [:string, :keep],
    check_releases: :boolean,
    format: :string,
    rel_dir: :string,
    skip_rel: :boolean,
    strict: :boolean,
    validate_cookie: :boolean
  ]

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) when is_list(args) do
    run(args, nil)
  end

  @doc false
  @spec run([String.t()], keyword() | nil) :: :ok
  def run(args, project_config) when is_list(args) do
    opts = parse_opts!(args)
    {:ok, report} = DistGuard.audit(build_audit_policy(opts))
    rel_status = verify_rel_dir(opts.skip_rel, opts.rel_dir, opts.bind_ips)
    cfg_status = verify_project_releases(opts.check_releases, opts.skip_rel, project_config)

    summary = %{strict: opts.strict, rel: rel_status, config: cfg_status}
    :ok = emit_output(opts.format, report, summary)
    fail_if_noncompliant!(report, rel_status, cfg_status)
  end

  ## Helpers

  defp parse_opts!(args) do
    {parsed, rest, invalid} = OptionParser.parse(args, strict: @switches)
    :ok = validate_cli_args!(rest, invalid)

    %{
      format: parse_format!(Keyword.get(parsed, :format, "text")),
      rel_dir: Keyword.get(parsed, :rel_dir, "rel"),
      skip_rel: Keyword.get(parsed, :skip_rel, false),
      strict: Keyword.get(parsed, :strict, false),
      validate_cookie: Keyword.get(parsed, :validate_cookie, false),
      check_releases: Keyword.get(parsed, :check_releases, false),
      bind_ips: parse_bind_ips!(parsed)
    }
  end

  defp validate_cli_args!(rest, invalid) do
    cond do
      invalid != [] ->
        Mix.raise("Invalid options passed to mix dist_guard.check: #{inspect(invalid)}")

      rest != [] ->
        Mix.raise("Unexpected arguments passed to mix dist_guard.check: #{inspect(rest)}")

      true ->
        :ok
    end
  end

  defp parse_bind_ips!(parsed) do
    parsed
    |> Keyword.get_values(:bind_ip)
    |> Enum.map(&parse_ip!/1)
  end

  defp parse_ip!(raw) do
    case :inet.parse_strict_address(String.to_charlist(raw)) do
      {:ok, ip} -> ip
      {:error, _reason} -> Mix.raise("Invalid --bind-ip #{inspect(raw)}")
    end
  end

  defp build_audit_policy(%{strict: strict?, validate_cookie: validate_cookie?, bind_ips: ips}) do
    base = [
      lock_kernel: strict?,
      require_bind: strict?,
      check_epmd: strict?,
      validate_cookie: validate_cookie?
    ]

    maybe_put_bind_ips(base, ips)
  end

  defp maybe_put_bind_ips(opts, []), do: opts
  defp maybe_put_bind_ips(opts, bind_ips), do: Keyword.put(opts, :bind_ips, bind_ips)

  defp verify_rel_dir(true, _rel_dir, _bind_ips), do: :skipped

  defp verify_rel_dir(false, rel_dir, bind_ips) do
    policy_opts = maybe_put_bind_ips([], bind_ips)
    Release.verify_templates(rel_dir, policy: policy_opts)
  end

  defp verify_project_releases(false, _skip_rel?, _project_config), do: :skipped

  defp verify_project_releases(true, skip_rel?, nil) do
    verify_project_releases(true, skip_rel?, Project.config())
  end

  defp verify_project_releases(true, skip_rel?, project_config) when is_list(project_config) do
    releases = Keyword.get(project_config, :releases)
    Release.verify_config(releases, require_assemble_step: skip_rel?)
  end

  defp parse_format!("text"), do: :text
  defp parse_format!("json"), do: :json

  defp parse_format!(other),
    do: Mix.raise("Invalid --format #{inspect(other)} (expected text or json)")

  defp emit_output(:json, report, summary) do
    payload =
      report
      |> Audit.to_map()
      |> Map.merge(%{
        strict: summary.strict,
        release_files: format_status(summary.rel),
        release_config: format_status(summary.config)
      })

    IO.puts(JSON.encode!(payload))
  end

  defp emit_output(:text, report, summary) do
    IO.puts([
      "dist_guard mode=",
      Atom.to_string(report.mode),
      " strict=",
      Atom.to_string(summary.strict),
      " compliant=",
      Atom.to_string(report.compliant),
      " alive=",
      Atom.to_string(report.alive),
      " node=",
      Atom.to_string(report.node),
      " release_files=",
      format_status(summary.rel),
      " release_config=",
      format_status(summary.config)
    ])
  end

  defp format_status(:ok), do: "ok"
  defp format_status(:skipped), do: "skipped"
  defp format_status({:error, err}), do: Atom.to_string(err.reason)

  defp fail_if_noncompliant!(%Audit{compliant: false, violations: violations}, _rel, _cfg) do
    Mix.raise("DistGuard runtime check failed: #{inspect(violations)}")
  end

  defp fail_if_noncompliant!(_report, {:error, err}, _cfg) do
    Mix.raise(Exception.message(err))
  end

  defp fail_if_noncompliant!(_report, _rel, {:error, err}) do
    Mix.raise(Exception.message(err))
  end

  defp fail_if_noncompliant!(_report, _rel, _cfg), do: :ok
end
