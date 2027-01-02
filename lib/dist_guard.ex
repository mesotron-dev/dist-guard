defmodule DistGuard do
  @moduledoc """
  BEAM distribution lockdown and `mix release` hardening for standalone Elixir
  1.20+ and Erlang/OTP 27–29 nodes.

  By default, `mix release` starts `epmd` and opens an unencrypted TCP
  distribution listener (`RELEASE_DISTRIBUTION=sname`). `DistGuard` `v0.1.0`
  enforces a single-node `:standalone` posture across two complementary layers:

    1. **Automatic OTP Boot Guard:** When `:dist_guard` starts in the host
       application's dependency tree, it locks `:kernel` distribution defaults
       and evaluates live ERTS state against `DistGuard.Policy` (controlled via
       `config :dist_guard, enforce_on_start: true, policy: [...]`).
    2. **Build-Time Release Hardening:** `DistGuard.release/2` (wrapped in a
       lazy 0-arity closure inside `mix.exs` `releases`, e.g.
       `my_app: fn -> DistGuard.release([], validate_cookie: true) end`) and
       `mix dist_guard.init` harden `env.sh` and `vm.args`, register
       `DistGuard.ConfigProvider`, and generate 256-bit CSPRNG build cookies.
  """
  @moduledoc since: "0.1.0"

  alias DistGuard.Audit
  alias DistGuard.Cookie
  alias DistGuard.Error
  alias DistGuard.Policy
  alias DistGuard.Release
  alias DistGuard.Runtime

  @doc """
  Generates a 256-bit cryptographically random Base64URL release cookie string.

  ## Examples

      iex> cookie = DistGuard.generate_cookie()
      iex> byte_size(cookie) == 43 and DistGuard.Cookie.valid?(cookie)
      true

  """
  @doc since: "0.1.0"
  @spec generate_cookie() :: Cookie.t()
  defdelegate generate_cookie(), to: Cookie, as: :generate

  @doc """
  Audits the current BEAM node against `policy_opts` without mutating state.

  ## Examples

      iex> {:ok, report} = DistGuard.audit(lock_kernel: false, require_bind: false)
      iex> report.mode
      :standalone

  """
  @doc since: "0.1.0"
  @spec audit(policy_opts :: keyword()) :: {:ok, Audit.t()} | {:error, Error.t()}
  def audit(policy_opts \\ []) when is_list(policy_opts) do
    audit(policy_opts, [])
  end

  @doc false
  @spec audit(keyword(), keyword()) :: {:ok, Audit.t()} | {:error, Error.t()}
  def audit(policy_opts, probes) when is_list(policy_opts) and is_list(probes) do
    with {:ok, policy} <- Policy.new(policy_opts) do
      {:ok, Audit.run(policy, probes)}
    end
  end

  @doc """
  Applies `:kernel` defense-in-depth locks and enforces `policy_opts` against
  the running BEAM node.
  """
  @doc since: "0.1.0"
  @spec enforce(policy_opts :: keyword(), runtime_opts :: keyword()) ::
          {:ok, Audit.t()} | {:error, Error.t()}
  def enforce(policy_opts \\ [], runtime_opts \\ [])
      when is_list(policy_opts) and is_list(runtime_opts) do
    enforce(policy_opts, runtime_opts, [])
  end

  @doc false
  @spec enforce(keyword(), keyword(), keyword()) :: {:ok, Audit.t()} | {:error, Error.t()}
  def enforce(policy_opts, runtime_opts, probes)
      when is_list(policy_opts) and is_list(runtime_opts) and is_list(probes) do
    with {:ok, policy} <- Policy.new(policy_opts) do
      Runtime.enforce(policy, runtime_opts, probes)
    end
  end

  @doc """
  Applies `:kernel` defense-in-depth locks and enforces `policy_opts`, raising
  `DistGuard.Error` on invalid options or policy violations.
  """
  @doc since: "0.1.0"
  @spec enforce!(policy_opts :: keyword(), runtime_opts :: keyword()) :: Audit.t()
  def enforce!(policy_opts \\ [], runtime_opts \\ [])
      when is_list(policy_opts) and is_list(runtime_opts) do
    enforce!(policy_opts, runtime_opts, [])
  end

  @doc false
  @spec enforce!(keyword(), keyword(), keyword()) :: Audit.t()
  def enforce!(policy_opts, runtime_opts, probes)
      when is_list(policy_opts) and is_list(runtime_opts) and is_list(probes) do
    policy = Policy.new!(policy_opts)
    Runtime.enforce!(policy, runtime_opts, probes)
  end

  @doc """
  Composes a hardened standalone `mix release` configuration with
  `&DistGuard.Release.assemble/1`, `DistGuard.ConfigProvider`, and a 256-bit
  CSPRNG build cookie.
  """
  @doc since: "0.1.0"
  @spec release(release_opts :: keyword(), provider_opts :: keyword()) :: keyword()
  defdelegate release(release_opts \\ [], provider_opts \\ []),
    to: Release,
    as: :config

  @doc """
  Creates or updates standalone lockdown blocks in `env.sh.eex` and
  `vm.args.eex` inside `rel_dir`.
  """
  @doc since: "0.1.0"
  @spec write_templates(rel_dir :: Path.t(), opts :: keyword()) ::
          {:ok, Release.template_paths()} | {:error, Error.t()}
  defdelegate write_templates(rel_dir \\ "rel", opts \\ []), to: Release

  @doc """
  Verifies standalone lockdown blocks in `env.sh.eex` and `vm.args.eex` inside
  `rel_dir`.
  """
  @doc since: "0.1.0"
  @spec verify_templates(rel_dir :: Path.t(), opts :: keyword()) :: :ok | {:error, Error.t()}
  defdelegate verify_templates(rel_dir \\ "rel", opts \\ []), to: Release
end
