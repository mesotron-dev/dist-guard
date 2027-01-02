defmodule DistGuard.Runtime do
  @moduledoc """
  Functions for applying `:kernel` distribution locks and enforcing a
  `DistGuard.Policy` against the running BEAM node.
  """
  @moduledoc since: "0.1.0"

  alias DistGuard.Audit
  alias DistGuard.Error
  alias DistGuard.Policy

  @allowed_opts [:apply_locks]

  @doc """
  Applies defense-in-depth `:kernel` distribution locks when
  `policy.lock_kernel` is `true`.

  Forces `:connect_all` to `false` and populates `:dist_auto_connect` (`:never`)
  and `:inet_dist_use_interface` (selecting an address-family-compatible IP from
  `policy.bind_ips`, or `hd(policy.bind_ips)` if none matches) when unset,
  preserving any pre-existing non-`nil` values so explicit unsafe overrides fail
  closed during auditing.
  """
  @doc since: "0.1.0"
  @spec lock_kernel(policy :: Policy.t()) :: :ok
  def lock_kernel(%Policy{} = policy) do
    lock_kernel(policy, &:init.get_argument/1)
  end

  @doc """
  Applies `:kernel` locks (unless `apply_locks: false` is passed) and enforces
  `policy` against the running BEAM node.

  ## Options

    * `:apply_locks` - runs `lock_kernel/1` prior to auditing when `true`
      (default: `true`).

  """
  @doc since: "0.1.0"
  @spec enforce(policy :: Policy.t(), opts :: keyword()) ::
          {:ok, Audit.t()} | {:error, Error.t()}
  def enforce(%Policy{} = policy, opts \\ []) when is_list(opts) do
    enforce(policy, opts, [])
  end

  @doc false
  @spec enforce(Policy.t(), keyword(), keyword()) :: {:ok, Audit.t()} | {:error, Error.t()}
  def enforce(%Policy{} = policy, opts, probes) when is_list(opts) and is_list(probes) do
    with {:ok, apply_locks?} <- validate_opts(opts) do
      :ok = maybe_lock_kernel(policy, apply_locks?, probes)
      report = Audit.run(policy, probes)

      if report.compliant do
        {:ok, report}
      else
        handle_violation(policy, report, probes)
      end
    end
  end

  @doc """
  Enforces `policy` as in `enforce/2`, raising `DistGuard.Error` on violation
  or invalid options.
  """
  @doc since: "0.1.0"
  @spec enforce!(policy :: Policy.t(), opts :: keyword()) :: Audit.t()
  def enforce!(%Policy{} = policy, opts \\ []) when is_list(opts) do
    enforce!(policy, opts, [])
  end

  @doc false
  @spec enforce!(Policy.t(), keyword(), keyword()) :: Audit.t()
  def enforce!(%Policy{} = policy, opts, probes) when is_list(opts) and is_list(probes) do
    case enforce(policy, opts, probes) do
      {:ok, report} -> report
      {:error, error} -> raise error
    end
  end

  ## Helpers

  defp lock_kernel(%Policy{lock_kernel: false}, _init_arg_fn), do: :ok

  defp lock_kernel(%Policy{lock_kernel: true, bind_ips: bind_ips}, init_arg_fn) do
    primary_ip = select_bind_ip(bind_ips, init_arg_fn)
    :ok = Application.put_env(:kernel, :connect_all, false)
    :ok = put_new_kernel_env(:dist_auto_connect, :never)
    :ok = put_new_kernel_env(:inet_dist_use_interface, primary_ip)
    :ok
  end

  defp maybe_lock_kernel(_policy, false, _probes), do: :ok

  defp maybe_lock_kernel(policy, true, probes) do
    init_arg_fn = Keyword.get(probes, :init_arg_fn, &:init.get_argument/1)
    lock_kernel(policy, init_arg_fn)
  end

  defp select_bind_ip([first | _] = bind_ips, init_arg_fn) do
    case proto_family(init_arg_fn) do
      :ipv6 -> Enum.find(bind_ips, first, &:inet.is_ipv6_address/1)
      :ipv4 -> Enum.find(bind_ips, first, &:inet.is_ipv4_address/1)
    end
  end

  defp proto_family(init_arg_fn) do
    case init_arg_fn.(:proto_dist) do
      {:ok, [[chars | _] | _]} when chars in [~c"inet6_tcp", ~c"inet6_tls"] -> :ipv6
      _other -> :ipv4
    end
  end

  defp validate_opts(opts) do
    if Keyword.keyword?(opts) do
      check_runtime_opts(opts)
    else
      {:error, Error.exception(reason: :invalid_policy, details: {:invalid_runtime_opts, opts})}
    end
  end

  defp check_runtime_opts(opts) do
    unknown = Enum.uniq(Keyword.keys(opts)) -- @allowed_opts

    if unknown == [] do
      validate_apply_locks(Keyword.get(opts, :apply_locks, true))
    else
      err = Error.exception(reason: :invalid_policy, details: {:unknown_runtime_opts, unknown})
      {:error, err}
    end
  end

  defp validate_apply_locks(flag) when is_boolean(flag), do: {:ok, flag}

  defp validate_apply_locks(other) do
    {:error, Error.exception(reason: :invalid_policy, details: {:apply_locks, other})}
  end

  defp put_new_kernel_env(key, default) do
    case Application.get_env(:kernel, key) do
      nil -> Application.put_env(:kernel, key, default)
      _existing -> :ok
    end
  end

  defp handle_violation(%Policy{on_violation: :report_only}, report, _probes) do
    {:ok, report}
  end

  defp handle_violation(%Policy{on_violation: :fail_closed}, report, _probes) do
    fail_with_primary(report)
  end

  defp handle_violation(%Policy{on_violation: :stop_distribution} = policy, report, probes) do
    if :distribution_active in report.violations do
      stop_fn = Keyword.get(probes, :stop_dist_fn, &:net_kernel.stop/0)
      stop_and_recheck(stop_fn, policy, probes)
    else
      fail_with_primary(report)
    end
  end

  defp stop_and_recheck(stop_fn, policy, probes) do
    case stop_fn.() do
      :ok ->
        verify_stopped_node(policy, probes)

      {:error, reason} ->
        err = Error.exception(reason: :distribution_active, details: {:stop_failed, reason})
        {:error, err}
    end
  end

  defp verify_stopped_node(policy, probes) do
    recheck = Audit.run(policy, probes)

    if recheck.compliant do
      {:ok, recheck}
    else
      fail_with_primary(recheck)
    end
  end

  defp fail_with_primary(report) do
    primary = hd(report.violations)
    {:error, Error.exception(reason: primary, details: Audit.to_map(report))}
  end
end
