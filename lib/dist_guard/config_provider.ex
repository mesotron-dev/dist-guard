defmodule DistGuard.ConfigProvider do
  @moduledoc """
  `Config.Provider` integration for standalone `mix release` deployments.

  Verifies at boot that `RELEASE_DISTRIBUTION` has not been overridden to
  `"sname"` or `"name"`, confirms ERTS distribution was not pre-started via raw
  VM flags (`Node.alive?/0`), optionally validates `RELEASE_COOKIE` via
  `DistGuard.Cookie.validate!/1`, and merges release-grade `:dist_guard` policy
  defaults (`check_epmd: true`).

  Explicit options passed to `{DistGuard.ConfigProvider, opts}` take precedence
  over compile-time `:dist_guard` `:policy` entries, matching
  `DistGuard.Release.assemble/1`. Because `mix release` defaults to
  `reboot_system_after_config: false` (where `:kernel` is already configured via
  `vm.args` before `Config.Provider` runs), `:kernel` keys are only merged into
  `config` when `configure_kernel: true` is passed for rebooting releases.
  """
  @moduledoc since: "0.1.0"

  @behaviour Config.Provider

  alias Config.Reader
  alias DistGuard.Cookie
  alias DistGuard.Error
  alias DistGuard.Policy

  @allowed_opts [
    :bind_ips,
    :check_epmd,
    :configure_kernel,
    :validate_cookie
  ]

  @impl Config.Provider
  @spec init(opts :: keyword()) :: keyword()
  def init(opts) when is_list(opts) do
    :ok = validate_opts!(opts)
    opts
  end

  @impl Config.Provider
  @spec load(config :: keyword(), opts :: keyword()) :: keyword()
  def load(config, opts) when is_list(config) and is_list(opts) do
    load(config, opts, [])
  end

  @doc false
  @spec load(keyword(), keyword(), keyword()) :: keyword()
  def load(config, opts, probes)
      when is_list(config) and is_list(opts) and is_list(probes) do
    :ok = validate_opts!(opts)
    env_fn = Keyword.get(probes, :env_fn, &System.get_env/1)
    alive_fn = Keyword.get(probes, :alive_fn, &Node.alive?/0)
    node_fn = Keyword.get(probes, :node_fn, &:erlang.node/0)
    cookie_fn = Keyword.get(probes, :cookie_fn, &Node.get_cookie/0)

    {dist_guard_cfg, merged_policy} = build_dist_guard_config(config, opts)
    policy = Policy.new!(merged_policy)

    :ok = ensure_non_distributed_env!(env_fn)
    :ok = ensure_node_not_alive!(alive_fn, node_fn)
    :ok = maybe_validate_cookie!(policy.validate_cookie, cookie_fn, env_fn)

    Reader.merge(config, build_overrides(dist_guard_cfg, policy, opts))
  end

  ## Helpers

  defp validate_opts!(opts) do
    :ok = ensure_keyword_opts!(opts)
    unknown = Enum.uniq(Keyword.keys(opts)) -- @allowed_opts

    if unknown != [] do
      raise Error,
        reason: :invalid_policy,
        details: {:unknown_config_provider_keys, unknown}
    end

    :ok = validate_kernel_flag!(Keyword.get(opts, :configure_kernel, false))
    _policy = Policy.new!(extract_policy_opts(opts))
    :ok
  end

  defp ensure_keyword_opts!(opts) do
    if Keyword.keyword?(opts) do
      :ok
    else
      raise Error,
        reason: :invalid_policy,
        details: {:invalid_config_provider_opts, opts}
    end
  end

  defp validate_kernel_flag!(val) when is_boolean(val), do: :ok

  defp validate_kernel_flag!(other) do
    raise Error,
      reason: :invalid_policy,
      details: {:configure_kernel, other}
  end

  defp extract_policy_opts(opts) do
    explicit = Keyword.take(opts, [:bind_ips, :check_epmd, :validate_cookie])
    Keyword.merge([check_epmd: true, validate_cookie: false], explicit)
  end

  defp ensure_non_distributed_env!(env_fn) do
    case env_fn.("RELEASE_DISTRIBUTION") do
      val when val in [nil, "", "none"] ->
        :ok

      active ->
        raise Error,
          reason: :distribution_active,
          details: {:release_distribution_env, active}
    end
  end

  defp ensure_node_not_alive!(alive_fn, node_fn) do
    if alive_fn.() do
      raise Error,
        reason: :distribution_active,
        details: {:node_alive, node_fn.()}
    else
      :ok
    end
  end

  defp maybe_validate_cookie!(false, _cookie_fn, _env_fn), do: :ok

  defp maybe_validate_cookie!(true, cookie_fn, env_fn) do
    cookie = Cookie.resolve(cookie_fn.(), env_fn.("RELEASE_COOKIE"))
    Cookie.validate!(cookie)
  end

  defp build_dist_guard_config(config, opts) do
    existing_dg = Keyword.get(config, :dist_guard, [])
    existing_policy = Keyword.get(existing_dg, :policy, [])
    explicit_policy = Keyword.take(opts, [:bind_ips, :check_epmd, :validate_cookie])

    merged_policy =
      existing_policy
      |> Keyword.put_new(:check_epmd, true)
      |> Keyword.put_new(:validate_cookie, false)
      |> Keyword.merge(explicit_policy)

    {Keyword.put(existing_dg, :policy, merged_policy), merged_policy}
  end

  defp build_overrides(dist_guard_cfg, %Policy{bind_ips: [primary_ip | _]}, opts) do
    if Keyword.get(opts, :configure_kernel, false) do
      [
        dist_guard: dist_guard_cfg,
        kernel: [
          connect_all: false,
          dist_auto_connect: :never,
          inet_dist_use_interface: primary_ip
        ]
      ]
    else
      [dist_guard: dist_guard_cfg]
    end
  end
end
