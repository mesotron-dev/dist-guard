defmodule DistGuard.Error do
  @moduledoc """
  Exception raised or returned across `DistGuard` validation, release, and
  runtime boundaries.

  ## Examples

      iex> err = DistGuard.Error.exception(reason: :invalid_cookie, details: :missing)
      iex> Exception.message(err)
      "invalid distribution cookie (cookie is unset)"

  """
  @moduledoc since: "0.1.0"

  @typedoc """
  Machine-readable failure reason atom.
  """
  @type reason ::
          :distribution_active
          | :epmd_enabled
          | :invalid_cookie
          | :invalid_digest
          | :invalid_policy
          | :invalid_release_config
          | :ip_family_mismatch
          | :release_file_drift
          | :release_file_missing
          | :unsafe_auto_connect
          | :unsafe_bind_interface
          | :unsafe_connect_all
          | :unsupported_mode
          | atom()

  @typedoc """
  Structured `DistGuard` exception.
  """
  @type t :: %__MODULE__{
          reason: reason(),
          message: String.t(),
          details: term()
        }

  defexception [:reason, :message, :details]

  @impl true
  @spec message(t()) :: String.t()
  def message(%__MODULE__{message: message}) when is_binary(message), do: message

  @impl true
  @spec exception(keyword()) :: t()
  def exception(opts) when is_list(opts) do
    reason = Keyword.fetch!(opts, :reason)
    details = Keyword.get(opts, :details)

    message =
      Keyword.get_lazy(opts, :message, fn ->
        format_message(reason, details)
      end)

    %__MODULE__{reason: reason, message: message, details: details}
  end

  ## Helpers

  defp format_message(:distribution_active, details),
    do: "Erlang distribution is active on a standalone node: #{inspect(details)}"

  defp format_message(:epmd_enabled, details),
    do: "EPMD daemon is not disabled (-start_epmd false missing): #{inspect(details)}"

  defp format_message(:unsafe_connect_all, details),
    do: "kernel :connect_all is enabled instead of false: #{inspect(details)}"

  defp format_message(:unsafe_auto_connect, details),
    do: "kernel :dist_auto_connect is not set to :never: #{inspect(details)}"

  defp format_message(:unsafe_bind_interface, details),
    do: "kernel :inet_dist_use_interface is outside allowed bind_ips: #{inspect(details)}"

  defp format_message(:ip_family_mismatch, details),
    do:
      "kernel :inet_dist_use_interface address family does not match -proto_dist: " <>
        inspect(details)

  defp format_message(:unsupported_mode, mode),
    do:
      "mode #{inspect(mode)} is not supported in dist_guard v0.1.0 " <>
        "(only :standalone is available; :mtls arrives in v0.2.0 and :noise in v0.3.0)"

  defp format_message(:invalid_policy, details),
    do: "invalid DistGuard policy option: #{inspect(details)}"

  defp format_message(:invalid_cookie, details),
    do: "invalid distribution cookie (#{format_cookie_details(details)})"

  defp format_message(:invalid_digest, details),
    do: "invalid cryptographic digest pin: #{inspect(details)}"

  defp format_message(:release_file_missing, details),
    do: "required release file is missing: #{inspect(details)}"

  defp format_message(:release_file_drift, details),
    do: "release file is missing or has a malformed DIST_GUARD block: #{inspect(details)}"

  defp format_message(:invalid_release_config, details),
    do: "mix release configuration is missing required DistGuard options: #{inspect(details)}"

  defp format_message(other, details),
    do: "DistGuard error (#{inspect(other)}): #{inspect(details)}"

  defp format_cookie_details(:missing), do: "cookie is unset"
  defp format_cookie_details(:invalid_type), do: "expected an atom or UTF-8 string"
  defp format_cookie_details(:unsafe_characters), do: "contains unsafe characters"
  defp format_cookie_details(:low_diversity), do: "requires at least 8 distinct bytes"
  defp format_cookie_details({:too_short, size}), do: "got #{size} bytes, minimum is 32"
  defp format_cookie_details({:exceeds_atom_limit, size}), do: "got #{size} bytes, maximum is 255"
  defp format_cookie_details(other), do: inspect(other)
end
