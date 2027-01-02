defmodule DistGuard.Audit do
  @moduledoc """
  Side-effect-free inspector evaluating live ERTS distribution posture against a
  `DistGuard.Policy`.
  """
  @moduledoc since: "0.1.0"

  alias DistGuard.Cookie
  alias DistGuard.Digest
  alias DistGuard.Error
  alias DistGuard.Policy

  @typedoc """
  Point-in-time node distribution posture report.
  """
  @type t :: %__MODULE__{
          mode: Policy.mode(),
          compliant: boolean(),
          alive: boolean(),
          node: node(),
          proto_dist: String.t(),
          start_epmd: boolean(),
          epmd_address: String.t() | nil,
          connect_all: boolean(),
          dist_auto_connect: term(),
          bind_interface: :inet.ip_address() | term(),
          cookie_fingerprint: Digest.t() | nil,
          violations: [Error.reason()]
        }

  @enforce_keys [
    :mode,
    :compliant,
    :alive,
    :node,
    :proto_dist,
    :start_epmd,
    :epmd_address,
    :connect_all,
    :dist_auto_connect,
    :bind_interface,
    :cookie_fingerprint,
    :violations
  ]
  defstruct @enforce_keys

  @doc """
  Evaluates live BEAM distribution state against `policy` without mutating
  runtime configuration.
  """
  @doc since: "0.1.0"
  @spec run(policy :: Policy.t()) :: t()
  def run(%Policy{} = policy) do
    run(policy, [])
  end

  @doc false
  @spec run(Policy.t(), keyword()) :: t()
  def run(%Policy{} = policy, probes) when is_list(probes) do
    state = sample_runtime(probes)
    violations = collect_violations(policy, state)

    %__MODULE__{
      mode: policy.mode,
      compliant: violations == [],
      alive: state.alive,
      node: state.current_node,
      proto_dist: state.proto_dist,
      start_epmd: state.start_epmd,
      epmd_address: state.epmd_addr,
      connect_all: state.raw_connect_all != false,
      dist_auto_connect: state.auto_connect,
      bind_interface: state.bind_ip,
      cookie_fingerprint: Cookie.fingerprint(state.cookie),
      violations: violations
    }
  end

  @doc """
  Converts `report` into a JSON-serializable map with string and primitive values.
  """
  @doc since: "0.1.0"
  @spec to_map(report :: t()) :: map()
  def to_map(%__MODULE__{} = report) do
    %{
      mode: Atom.to_string(report.mode),
      compliant: report.compliant,
      alive: report.alive,
      node: Atom.to_string(report.node),
      proto_dist: report.proto_dist,
      start_epmd: report.start_epmd,
      epmd_address: report.epmd_address,
      connect_all: report.connect_all,
      dist_auto_connect: format_term(report.dist_auto_connect),
      bind_interface: format_ip(report.bind_interface),
      cookie_fingerprint: report.cookie_fingerprint,
      violations: Enum.map(report.violations, &Atom.to_string/1)
    }
  end

  @doc """
  Encodes `report` as a UTF-8 JSON binary using Elixir's built-in `JSON` module.
  """
  @doc since: "0.1.0"
  @spec to_json(report :: t()) :: String.t()
  def to_json(%__MODULE__{} = report) do
    report
    |> to_map()
    |> JSON.encode!()
  end

  ## Helpers

  defp sample_runtime(probes) do
    alive_fn = Keyword.get(probes, :alive_fn, &Node.alive?/0)
    node_fn = Keyword.get(probes, :node_fn, &:erlang.node/0)
    init_arg_fn = Keyword.get(probes, :init_arg_fn, &:init.get_argument/1)
    kernel_env_fn = Keyword.get(probes, :kernel_env_fn, &Application.get_env(:kernel, &1))
    sys_env_fn = Keyword.get(probes, :sys_env_fn, &System.get_env/1)
    cookie_fn = Keyword.get(probes, :cookie_fn, &Node.get_cookie/0)

    %{
      alive: alive_fn.(),
      current_node: node_fn.(),
      proto_dist: first_init_arg(init_arg_fn, :proto_dist, "inet_tcp"),
      start_epmd: last_init_arg(init_arg_fn, :start_epmd, "true") != "false",
      epmd_addr: sys_env_fn.("ERL_EPMD_ADDRESS"),
      raw_connect_all: resolve_connect_all(kernel_env_fn, init_arg_fn),
      auto_connect: kernel_env_fn.(:dist_auto_connect),
      bind_ip: kernel_env_fn.(:inet_dist_use_interface),
      cookie: Cookie.resolve(cookie_fn.(), sys_env_fn.("RELEASE_COOKIE"))
    }
  end

  defp resolve_connect_all(kernel_env_fn, init_arg_fn) do
    case kernel_env_fn.(:connect_all) do
      nil -> init_connect_all(init_arg_fn)
      explicit -> explicit
    end
  end

  defp init_connect_all(init_arg_fn) do
    if last_init_arg(init_arg_fn, :connect_all, nil) == "false" do
      false
    else
      nil
    end
  end

  defp collect_violations(policy, state) do
    []
    |> maybe_flag(state.alive, :distribution_active)
    |> maybe_flag(policy.check_epmd and state.start_epmd, :epmd_enabled)
    |> maybe_flag(invalid_connect_all?(policy, state.raw_connect_all), :unsafe_connect_all)
    |> maybe_flag(invalid_auto_connect?(policy, state.auto_connect), :unsafe_auto_connect)
    |> maybe_flag(invalid_bind?(policy, state.bind_ip), :unsafe_bind_interface)
    |> maybe_flag(ip_family_mismatch?(state.proto_dist, state.bind_ip), :ip_family_mismatch)
    |> maybe_flag(invalid_cookie?(policy, state.cookie), :invalid_cookie)
    |> Enum.reverse()
  end

  defp invalid_connect_all?(%Policy{lock_kernel: true}, raw), do: raw != false
  defp invalid_connect_all?(%Policy{lock_kernel: false}, _raw), do: false

  defp invalid_auto_connect?(%Policy{lock_kernel: true}, auto),
    do: auto not in [:never, false]

  defp invalid_auto_connect?(%Policy{lock_kernel: false}, auto),
    do: not is_nil(auto) and auto not in [:never, false]

  defp invalid_bind?(%Policy{require_bind: true, bind_ips: allowed}, bind_ip),
    do: bind_ip not in allowed

  defp invalid_bind?(%Policy{require_bind: false, bind_ips: allowed}, bind_ip),
    do: not is_nil(bind_ip) and bind_ip not in allowed

  defp ip_family_mismatch?(proto_dist, bind_ip)
       when proto_dist in ["inet_tcp", "inet_tls"] do
    :inet.is_ipv6_address(bind_ip)
  end

  defp ip_family_mismatch?(proto_dist, bind_ip)
       when proto_dist in ["inet6_tcp", "inet6_tls"] do
    :inet.is_ipv4_address(bind_ip)
  end

  defp ip_family_mismatch?(_proto_dist, _bind_ip), do: false

  defp invalid_cookie?(%Policy{validate_cookie: false}, _cookie), do: false
  defp invalid_cookie?(%Policy{validate_cookie: true}, cookie), do: not Cookie.valid?(cookie)

  defp maybe_flag(acc, true, reason), do: [reason | acc]
  defp maybe_flag(acc, false, _reason), do: acc

  defp first_init_arg(init_arg_fn, flag, default) do
    case init_arg_fn.(flag) do
      {:ok, [[chars | _] | _]} when is_list(chars) -> List.to_string(chars)
      _other -> default
    end
  end

  defp last_init_arg(init_arg_fn, flag, default) do
    case init_arg_fn.(flag) do
      {:ok, occurrences} when is_list(occurrences) ->
        extract_last_arg(occurrences, default)

      _other ->
        default
    end
  end

  defp extract_last_arg(occurrences, default) do
    occurrences
    |> Enum.reverse()
    |> Enum.find_value(default, fn
      [chars | _] when is_list(chars) -> List.to_string(chars)
      _empty -> nil
    end)
  end

  defp format_term(nil), do: nil
  defp format_term(atom) when is_atom(atom), do: Atom.to_string(atom)
  defp format_term(other), do: inspect(other)

  defp format_ip(nil), do: nil

  defp format_ip(tuple) when is_tuple(tuple) do
    case :inet.ntoa(tuple) do
      chars when is_list(chars) -> List.to_string(chars)
      {:error, _reason} -> inspect(tuple)
    end
  end

  defp format_ip(other), do: inspect(other)
end
