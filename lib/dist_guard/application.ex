defmodule DistGuard.Application do
  @moduledoc false

  use Application

  alias DistGuard.Error
  alias DistGuard.Policy
  alias DistGuard.Runtime

  @impl Application
  @spec start(Application.start_type(), keyword()) :: {:ok, pid()} | {:error, term()}
  def start(_type, override_opts) when is_list(override_opts) do
    enforce = resolve_opt(override_opts, :enforce_on_start, true)
    policy_opts = resolve_opt(override_opts, :policy, [])
    runtime_opts = Keyword.get(override_opts, :runtime_opts, [])
    probes = Keyword.get(override_opts, :probes, [])
    sup_name = Keyword.get(override_opts, :supervisor_name, DistGuard.Supervisor)

    case enforce do
      true ->
        with {:ok, policy} <- Policy.new(policy_opts),
             {:ok, _report} <- Runtime.enforce(policy, runtime_opts, probes) do
          start_supervisor(sup_name)
        end

      false ->
        start_supervisor(sup_name)

      other ->
        err = Error.exception(reason: :invalid_policy, details: {:enforce_on_start, other})
        {:error, err}
    end
  end

  ## Helpers

  defp resolve_opt(override_opts, key, default) do
    case Keyword.fetch(override_opts, key) do
      {:ok, value} -> value
      :error -> Application.get_env(:dist_guard, key, default)
    end
  end

  defp start_supervisor(nil) do
    Supervisor.start_link([], strategy: :one_for_one)
  end

  defp start_supervisor(name) when is_atom(name) do
    Supervisor.start_link([], strategy: :one_for_one, name: name)
  end
end
