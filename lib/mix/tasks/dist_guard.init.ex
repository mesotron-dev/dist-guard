defmodule Mix.Tasks.DistGuard.Init do
  @shortdoc "Hardens rel/env.sh.eex and rel/vm.args.eex for standalone single-node lockdown"
  @moduledoc """
  Creates or idempotently updates `rel/env.sh.eex` and `rel/vm.args.eex` so
  `mix release` boots non-distributed (`RELEASE_DISTRIBUTION=none`,
  `-start_epmd false`) with loopback and no-auto-connect defense-in-depth flags.

  If `rel/env.sh.eex` and `rel/vm.args.eex` do not exist yet, minimal templates
  are created automatically. If you want Elixir's full commented starter
  templates as a base, run `mix release.init` prior to `mix dist_guard.init`.

  Fails closed if an existing file has an unclosed, duplicate, or orphaned
  `DIST_GUARD` fence marker unless `--force` is supplied.

  ## Switches

    * `--rel-dir` - path to release templates directory (default: `"rel"`).
    * `--bind-ip` - allowed IPv4 or IPv6 bind address (repeatable; the first
      address is written into `env.sh.eex` and `vm.args.eex`, emitting
      `-proto_dist inet6_tcp` when IPv6).
    * `--force` - repairs malformed `DIST_GUARD` fence markers while preserving
      surrounding custom lines.

  ## Examples

      mix dist_guard.init
      mix release.init && mix dist_guard.init
      mix dist_guard.init --rel-dir rel --bind-ip ::1
      mix dist_guard.init --force
  """
  use Mix.Task

  alias DistGuard.Release

  @switches [
    bind_ip: [:string, :keep],
    force: :boolean,
    rel_dir: :string
  ]

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) when is_list(args) do
    opts = parse_opts!(args)
    policy_opts = build_policy_opts(opts.bind_ips)

    case Release.write_templates(opts.rel_dir, force: opts.force, policy: policy_opts) do
      {:ok, paths} ->
        Mix.shell().info("Configured DistGuard standalone single-node lockdown:")
        Mix.shell().info("  updated: #{paths.env_sh}")
        Mix.shell().info("  updated: #{paths.vm_args}")
        :ok

      {:error, err} ->
        Mix.raise(
          "#{Exception.message(err)} (pass --force to repair malformed DIST_GUARD fences)"
        )
    end
  end

  ## Helpers

  defp parse_opts!(args) do
    {parsed, rest, invalid} = OptionParser.parse(args, strict: @switches)
    :ok = validate_cli_args!(rest, invalid)

    %{
      rel_dir: Keyword.get(parsed, :rel_dir, "rel"),
      force: Keyword.get(parsed, :force, false),
      bind_ips: parse_bind_ips!(parsed)
    }
  end

  defp validate_cli_args!(rest, invalid) do
    cond do
      invalid != [] ->
        Mix.raise("Invalid options passed to mix dist_guard.init: #{inspect(invalid)}")

      rest != [] ->
        Mix.raise("Unexpected arguments passed to mix dist_guard.init: #{inspect(rest)}")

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

  defp build_policy_opts([]), do: []
  defp build_policy_opts(bind_ips), do: [bind_ips: bind_ips]
end
