defmodule DistGuard.Policy do
  @moduledoc """
  Struct and validation functions for distribution security policies.

  Enforces `:standalone` (non-distributed) execution in `v0.1.0` while reserving
  `:mtls`, `:local_mtls`, `:cluster_mtls` (`otp_pki`), and `:noise` (`otp_noise`)
  mode identifiers and the `:transport` map for subsequent releases.
  """
  @moduledoc since: "0.1.0"

  alias DistGuard.Error

  @default_bind_ips [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]

  @allowed_keys [
    :bind_ips,
    :check_epmd,
    :lock_kernel,
    :mode,
    :on_violation,
    :require_bind,
    :transport,
    :validate_cookie
  ]

  @reserved_modes [:mtls, :local_mtls, :cluster_mtls, :noise]

  @typedoc """
  Supported distribution security posture mode.
  """
  @type mode :: :standalone

  @typedoc """
  Action taken when runtime enforcement detects a policy violation.
  """
  @type violation_action :: :fail_closed | :stop_distribution | :report_only

  @typedoc """
  Validated distribution security policy struct.
  """
  @type t :: %__MODULE__{
          schema_version: 1,
          mode: mode(),
          on_violation: violation_action(),
          lock_kernel: boolean(),
          check_epmd: boolean(),
          require_bind: boolean(),
          validate_cookie: boolean(),
          bind_ips: nonempty_list(:inet.ip_address()),
          transport: map()
        }

  @enforce_keys [
    :schema_version,
    :mode,
    :on_violation,
    :lock_kernel,
    :check_epmd,
    :require_bind,
    :validate_cookie,
    :bind_ips,
    :transport
  ]
  defstruct @enforce_keys

  @doc """
  Builds and validates a `DistGuard.Policy` struct from `opts`.

  ## Options

    * `:mode` - security mode, defaults to `:standalone`.
    * `:on_violation` - `:fail_closed` (default), `:stop_distribution`, or `:report_only`.
    * `:lock_kernel` - locks `:kernel` distribution settings when `true` (default: `true`).
    * `:check_epmd` - requires `-start_epmd false` boot flag when `true` (default: `false`).
    * `:require_bind` - requires `:inet_dist_use_interface` to be set to an IP in
      `:bind_ips` when `true` (default: `true`).
    * `:validate_cookie` - validates the active or `RELEASE_COOKIE` credential via
      `DistGuard.Cookie.valid?/1` when `true` (default: `false`).
    * `:bind_ips` - non-empty list of allowed IPv4/IPv6 bind tuples
      (default: `[{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]`).
    * `:transport` - reserved transport configuration map (default: `%{}`).

  ## Examples

      iex> {:ok, policy} = DistGuard.Policy.new(check_epmd: true)
      iex> {policy.mode, policy.check_epmd}
      {:standalone, true}

      iex> {:error, err} = DistGuard.Policy.new(mode: :mtls)
      iex> err.reason
      :unsupported_mode

  """
  @doc since: "0.1.0"
  @spec new(opts :: keyword()) :: {:ok, t()} | {:error, Error.t()}
  def new(opts \\ []) when is_list(opts) do
    with :ok <- validate_known_keys(opts),
         raw = resolve_opts(opts),
         :ok <- validate_mode(raw.mode),
         :ok <- validate_violation_action(raw.on_violation),
         :ok <- validate_booleans(boolean_opts(raw)),
         {:ok, bind_ips} <- validate_bind_ips(raw.bind_ips),
         {:ok, transport} <- validate_transport(raw.mode, raw.transport) do
      {:ok,
       %__MODULE__{
         schema_version: 1,
         mode: raw.mode,
         on_violation: raw.on_violation,
         lock_kernel: raw.lock_kernel,
         check_epmd: raw.check_epmd,
         require_bind: raw.require_bind,
         validate_cookie: raw.validate_cookie,
         bind_ips: bind_ips,
         transport: transport
       }}
    end
  end

  @doc """
  Builds a `DistGuard.Policy` struct as in `new/1`, raising `DistGuard.Error`
  on invalid options.

  ## Examples

      iex> policy = DistGuard.Policy.new!(validate_cookie: true)
      iex> policy.validate_cookie
      true

  """
  @doc since: "0.1.0"
  @spec new!(opts :: keyword()) :: t()
  def new!(opts \\ []) do
    case new(opts) do
      {:ok, policy} -> policy
      {:error, error} -> raise error
    end
  end

  ## Helpers

  defp resolve_opts(opts) do
    %{
      mode: Keyword.get(opts, :mode, :standalone),
      on_violation: Keyword.get(opts, :on_violation, :fail_closed),
      lock_kernel: Keyword.get(opts, :lock_kernel, true),
      check_epmd: Keyword.get(opts, :check_epmd, false),
      require_bind: Keyword.get(opts, :require_bind, true),
      validate_cookie: Keyword.get(opts, :validate_cookie, false),
      bind_ips: Keyword.get(opts, :bind_ips, @default_bind_ips),
      transport: Keyword.get(opts, :transport, %{})
    }
  end

  defp boolean_opts(raw) do
    [
      lock_kernel: raw.lock_kernel,
      check_epmd: raw.check_epmd,
      require_bind: raw.require_bind,
      validate_cookie: raw.validate_cookie
    ]
  end

  defp validate_known_keys(opts) do
    if Keyword.keyword?(opts) do
      check_unknown_keys(opts)
    else
      {:error, Error.exception(reason: :invalid_policy, details: {:invalid_options, opts})}
    end
  end

  defp check_unknown_keys(opts) do
    unknown = Enum.uniq(Keyword.keys(opts)) -- @allowed_keys

    if unknown == [] do
      :ok
    else
      {:error, Error.exception(reason: :invalid_policy, details: {:unknown_keys, unknown})}
    end
  end

  defp validate_mode(:standalone), do: :ok

  defp validate_mode(reserved) when reserved in @reserved_modes,
    do: {:error, Error.exception(reason: :unsupported_mode, details: reserved)}

  defp validate_mode(other),
    do: {:error, Error.exception(reason: :invalid_policy, details: {:mode, other})}

  defp validate_violation_action(action)
       when action in [:fail_closed, :stop_distribution, :report_only],
       do: :ok

  defp validate_violation_action(other),
    do: {:error, Error.exception(reason: :invalid_policy, details: {:on_violation, other})}

  defp validate_booleans(pairs) do
    Enum.reduce_while(pairs, :ok, fn {key, value}, :ok ->
      if is_boolean(value) do
        {:cont, :ok}
      else
        {:halt, {:error, Error.exception(reason: :invalid_policy, details: {key, value})}}
      end
    end)
  end

  defp validate_bind_ips([first | rest] = ips) do
    if :inet.is_ip_address(first) and valid_ip_list?(rest) do
      {:ok, ips}
    else
      {:error, Error.exception(reason: :invalid_policy, details: {:bind_ips, ips})}
    end
  end

  defp validate_bind_ips(other),
    do: {:error, Error.exception(reason: :invalid_policy, details: {:bind_ips, other})}

  defp valid_ip_list?([]), do: true
  defp valid_ip_list?([ip | rest]), do: :inet.is_ip_address(ip) and valid_ip_list?(rest)
  defp valid_ip_list?(_improper), do: false

  defp validate_transport(:standalone, empty) when empty in [%{}, []], do: {:ok, %{}}

  defp validate_transport(:standalone, other),
    do: {:error, Error.exception(reason: :invalid_policy, details: {:transport, other})}
end
