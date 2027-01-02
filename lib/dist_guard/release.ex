defmodule DistGuard.Release do
  @moduledoc """
  Functions for composing hardened `mix release` definitions, injecting
  post-`:assemble` boot blocks, and managing fenced `rel/` template files.
  """
  @moduledoc since: "0.1.0"

  alias DistGuard.ConfigProvider
  alias DistGuard.Cookie
  alias DistGuard.Error
  alias DistGuard.Policy

  @begin_sh "# BEGIN DIST_GUARD"
  @end_sh "# END DIST_GUARD"

  @begin_vm "## BEGIN DIST_GUARD"
  @end_vm "## END DIST_GUARD"

  @typedoc """
  Release struct or map passed to post-`:assemble` `mix release` steps.
  """
  @type t :: %{required(:version_path) => Path.t(), optional(atom()) => term()}

  @typedoc """
  Absolute paths to managed `env.sh.eex` and `vm.args.eex` release templates.
  """
  @type template_paths :: %{env_sh: Path.t(), vm_args: Path.t()}

  @doc """
  Composes a hardened standalone `mix release` keyword definition.

  Injects `&DistGuard.Release.assemble/1` (positioned before `:tar` when
  present), registers `{DistGuard.ConfigProvider, provider_opts}`, and assigns
  a 256-bit CSPRNG build cookie via `DistGuard.Cookie.generate/0` unless
  `:cookie` is already set.

  Wrap calls inside `mix.exs` `releases` in a 0-arity anonymous function
  (`my_app: fn -> DistGuard.release() end`) so `mix deps.get` can evaluate
  `mix.exs` before dependencies are fetched and compiled.
  """
  @doc since: "0.1.0"
  @spec config(opts :: keyword(), provider_opts :: keyword()) :: keyword()
  def config(opts \\ [], provider_opts \\ [])
      when is_list(opts) and is_list(provider_opts) do
    :ok = ensure_keyword_opts!(opts)
    validated_provider_opts = ConfigProvider.init(provider_opts)

    steps =
      opts
      |> Keyword.get(:steps, [:assemble])
      |> inject_assemble_step()

    providers =
      opts
      |> Keyword.get(:config_providers, [])
      |> inject_config_provider(validated_provider_opts)

    opts
    |> Keyword.put(:steps, steps)
    |> Keyword.put(:config_providers, providers)
    |> Keyword.put_new_lazy(:cookie, &Cookie.generate/0)
  end

  @doc """
  Post-`:assemble` `mix release` step that injects `DistGuard` lockdown blocks
  into the assembled release's `env.sh` and `vm.args` files.

  Derives `:bind_ips` from any registered `{DistGuard.ConfigProvider, opts}`
  entry on `release` (falling back to `:dist_guard` `:policy` application env)
  so assembled VM flags and boot-time policy enforcement stay aligned.
  """
  @doc since: "0.1.0"
  @spec assemble(release :: t()) :: t()
  def assemble(%{version_path: version_path} = release) when is_binary(version_path) do
    policy = resolve_assemble_policy(release)
    env_path = Path.join(version_path, "env.sh")
    vm_path = Path.join(version_path, "vm.args")

    env_content = upsert_content!(env_path, env_fence(policy))
    vm_content = upsert_content!(vm_path, vm_fence(policy))

    File.write!(env_path, env_content)
    File.write!(vm_path, vm_content)
    release
  end

  @doc """
  Verifies that every entry in a `mix.exs` `releases` keyword list registers
  `{DistGuard.ConfigProvider, opts}` (and `&DistGuard.Release.assemble/1`
  before `:tar` when `require_assemble_step: true`).

  ## Options

    * `:require_assemble_step` - requires `&DistGuard.Release.assemble/1` in
      `:steps` when `true` (default: `false`).

  """
  @doc since: "0.1.0"
  @spec verify_config(releases :: keyword() | nil, opts :: keyword()) ::
          :ok | {:error, Error.t()}
  def verify_config(releases, opts \\ [])

  def verify_config(empty, opts) when empty in [nil, []] and is_list(opts) do
    with {:ok, _parsed} <- validate_config_opts(opts) do
      {:error,
       Error.exception(
         reason: :invalid_release_config,
         details: :no_releases_configured
       )}
    end
  end

  def verify_config(releases, opts) when is_list(releases) and is_list(opts) do
    with {:ok, parsed} <- validate_config_opts(opts) do
      require_assemble? = Keyword.fetch!(parsed, :require_assemble_step)
      verify_all_configs(releases, require_assemble?)
    end
  end

  @doc """
  Returns the fenced POSIX shell lockdown block for `policy`.
  """
  @doc since: "0.1.0"
  @spec env_sh_block(policy :: Policy.t()) :: String.t()
  def env_sh_block(%Policy{mode: :standalone} = policy \\ Policy.new!()) do
    [primary_ip | _] = policy.bind_ips
    epmd_ip = format_epmd_ip(primary_ip)

    IO.iodata_to_binary([
      @begin_sh,
      "\nexport RELEASE_DISTRIBUTION=\"${RELEASE_DISTRIBUTION:-none}\"\n",
      "export ERL_EPMD_ADDRESS=\"${ERL_EPMD_ADDRESS:-",
      epmd_ip,
      "}\"\n",
      @end_sh
    ])
  end

  @doc """
  Returns the fenced `erlexec`-compatible `vm.args` lockdown block for `policy`.

  Emits `-proto_dist inet6_tcp` when the primary address in `policy.bind_ips`
  is an IPv6 8-tuple so the distribution transport matches the configured
  `:inet_dist_use_interface` tuple family.
  """
  @doc since: "0.1.0"
  @spec vm_args_block(policy :: Policy.t()) :: String.t()
  def vm_args_block(%Policy{mode: :standalone} = policy \\ Policy.new!()) do
    [primary_ip | _] = policy.bind_ips
    vm_ip = format_vm_tuple(primary_ip)
    proto_line = ipv6_proto_line(primary_ip)

    IO.iodata_to_binary([
      @begin_vm,
      "\n-start_epmd false\n",
      proto_line,
      "-kernel connect_all false\n",
      "-kernel dist_auto_connect never\n",
      "-kernel inet_dist_use_interface ",
      vm_ip,
      "\n",
      @end_vm
    ])
  end

  @doc """
  Creates or idempotently updates `env.sh.eex` and `vm.args.eex` inside
  `rel_dir` without overwriting custom user lines outside the fenced
  `DIST_GUARD` block.

  Fails closed with `:release_file_drift` if an existing file contains an
  unclosed, duplicate, or orphaned fence marker unless `force: true` is passed.

  ## Options

    * `:force` - repairs corrupted fence markers while preserving user lines
      outside managed blocks when `true` (default: `false`).
    * `:policy` - keyword options forwarded to `DistGuard.Policy.new/1`
      (default: `[]`).

  """
  @doc since: "0.1.0"
  @spec write_templates(rel_dir :: Path.t(), opts :: keyword()) ::
          {:ok, template_paths()} | {:error, Error.t()}
  def write_templates(rel_dir \\ "rel", opts \\ [])
      when is_binary(rel_dir) and is_list(opts) do
    expanded = Path.expand(rel_dir)
    env_path = Path.join(expanded, "env.sh.eex")
    vm_path = Path.join(expanded, "vm.args.eex")

    with {:ok, parsed} <- validate_write_opts(opts),
         {:ok, policy} <- Policy.new(Keyword.fetch!(parsed, :policy)),
         force? = Keyword.fetch!(parsed, :force),
         {:ok, env_content} <- build_fenced_content(env_path, env_fence(policy), force?),
         {:ok, vm_content} <- build_fenced_content(vm_path, vm_fence(policy), force?) do
      File.mkdir_p!(expanded)
      File.write!(env_path, env_content)
      File.write!(vm_path, vm_content)
      {:ok, %{env_sh: env_path, vm_args: vm_path}}
    end
  end

  @doc """
  Verifies that `env.sh.eex` and `vm.args.eex` in `rel_dir` exist, contain the
  expected `DIST_GUARD` lockdown blocks, and have no malformed fence markers.

  ## Options

    * `:policy` - keyword options forwarded to `DistGuard.Policy.new/1`
      (default: `[]`).

  """
  @doc since: "0.1.0"
  @spec verify_templates(rel_dir :: Path.t(), opts :: keyword()) :: :ok | {:error, Error.t()}
  def verify_templates(rel_dir \\ "rel", opts \\ [])
      when is_binary(rel_dir) and is_list(opts) do
    expanded = Path.expand(rel_dir)
    env_path = Path.join(expanded, "env.sh.eex")
    vm_path = Path.join(expanded, "vm.args.eex")

    with {:ok, parsed} <- validate_verify_opts(opts),
         {:ok, policy} <- Policy.new(Keyword.fetch!(parsed, :policy)),
         :ok <- verify_file(env_path, env_fence(policy)) do
      verify_file(vm_path, vm_fence(policy))
    end
  end

  ## Helpers

  defp resolve_assemble_policy(release) do
    base_opts = Application.get_env(:dist_guard, :policy, [])

    provider_opts =
      release
      |> Map.get(:config_providers, [])
      |> extract_provider_policy_opts()

    base_opts
    |> Keyword.merge(provider_opts)
    |> Policy.new!()
  end

  defp extract_provider_policy_opts(providers) when is_list(providers) do
    Enum.find_value(providers, [], fn
      {ConfigProvider, opts} when is_list(opts) ->
        validated = ConfigProvider.init(opts)
        Keyword.take(validated, [:bind_ips, :check_epmd, :validate_cookie])

      _other ->
        nil
    end)
  end

  defp ensure_keyword_opts!(opts) do
    if Keyword.keyword?(opts) do
      :ok
    else
      raise Error,
        reason: :invalid_policy,
        details: {:invalid_release_opts, opts}
    end
  end

  defp validate_write_opts(opts) do
    with {:ok, parsed} <- validate_keys(opts, force: false, policy: []),
         :ok <- validate_boolean(:force, Keyword.fetch!(parsed, :force)),
         :ok <- validate_keyword(:policy, Keyword.fetch!(parsed, :policy)) do
      {:ok, parsed}
    end
  end

  defp validate_verify_opts(opts) do
    with {:ok, parsed} <- validate_keys(opts, policy: []),
         :ok <- validate_keyword(:policy, Keyword.fetch!(parsed, :policy)) do
      {:ok, parsed}
    end
  end

  defp validate_config_opts(opts) do
    with {:ok, parsed} <- validate_keys(opts, require_assemble_step: false),
         :ok <-
           validate_boolean(
             :require_assemble_step,
             Keyword.fetch!(parsed, :require_assemble_step)
           ) do
      {:ok, parsed}
    end
  end

  defp validate_keys(opts, schema) do
    if Keyword.keyword?(opts) do
      validate_keyword_schema(opts, schema)
    else
      {:error, Error.exception(reason: :invalid_policy, details: {:invalid_options, opts})}
    end
  end

  defp validate_keyword_schema(opts, schema) do
    case Keyword.validate(opts, schema) do
      {:ok, parsed} ->
        {:ok, parsed}

      {:error, unknown} ->
        {:error, Error.exception(reason: :invalid_policy, details: {:unknown_keys, unknown})}
    end
  end

  defp validate_boolean(_key, val) when is_boolean(val), do: :ok

  defp validate_boolean(key, other) do
    {:error, Error.exception(reason: :invalid_policy, details: {key, other})}
  end

  defp validate_keyword(key, list) when is_list(list) do
    if Keyword.keyword?(list) do
      :ok
    else
      {:error, Error.exception(reason: :invalid_policy, details: {key, list})}
    end
  end

  defp validate_keyword(key, other) do
    {:error, Error.exception(reason: :invalid_policy, details: {key, other})}
  end

  defp format_epmd_ip(ip_tuple) do
    ip_tuple
    |> :inet.ntoa()
    |> List.to_string()
  end

  defp format_vm_tuple({a, b, c, d}) do
    "{#{a},#{b},#{c},#{d}}"
  end

  defp format_vm_tuple({a, b, c, d, e, f, g, h}) do
    "{#{a},#{b},#{c},#{d},#{e},#{f},#{g},#{h}}"
  end

  defp ipv6_proto_line(ip) do
    if :inet.is_ipv6_address(ip) do
      "-proto_dist inet6_tcp\n"
    else
      ""
    end
  end

  defp env_fence(policy) do
    %{
      header: "#!/bin/sh\n\n",
      begin_mark: @begin_sh,
      end_mark: @end_sh,
      block: env_sh_block(policy)
    }
  end

  defp vm_fence(policy) do
    %{
      header: "+pc unicode\n\n",
      begin_mark: @begin_vm,
      end_mark: @end_vm,
      block: vm_args_block(policy)
    }
  end

  defp inject_assemble_step(steps) do
    step_fn = &__MODULE__.assemble/1

    cond do
      Enum.any?(steps, &assemble_step?/1) ->
        steps

      :tar in steps ->
        {before_tar, [:tar | after_tar]} = Enum.split_while(steps, &(&1 != :tar))
        before_tar ++ [step_fn, :tar | after_tar]

      true ->
        steps ++ [step_fn]
    end
  end

  defp inject_config_provider(providers, provider_opts) do
    if config_provider_registered?(providers) do
      providers
    else
      providers ++ [{ConfigProvider, provider_opts}]
    end
  end

  defp verify_all_configs(releases, require_assemble?) do
    Enum.reduce_while(releases, :ok, fn {name, definition}, :ok ->
      case verify_single_config(name, resolve_config(definition), require_assemble?) do
        :ok -> {:cont, :ok}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp resolve_config(fun) when is_function(fun, 0), do: fun.()
  defp resolve_config(opts) when is_list(opts), do: opts

  defp verify_single_config(name, opts, require_assemble?) do
    providers = Keyword.get(opts, :config_providers, [])
    steps = Keyword.get(opts, :steps, [:assemble])

    if config_provider_registered?(providers) do
      verify_steps(name, steps, require_assemble?)
    else
      {:error,
       Error.exception(
         reason: :invalid_release_config,
         details: {name, :missing_config_provider}
       )}
    end
  end

  defp verify_steps(name, steps, require_assemble?) when is_list(steps) do
    assemble_idx = Enum.find_index(steps, &assemble_step?/1)
    tar_idx = Enum.find_index(steps, &(&1 == :tar))

    cond do
      require_assemble? and is_nil(assemble_idx) ->
        {:error,
         Error.exception(
           reason: :invalid_release_config,
           details: {name, :missing_assemble_step}
         )}

      not is_nil(assemble_idx) and not is_nil(tar_idx) and assemble_idx > tar_idx ->
        {:error,
         Error.exception(
           reason: :invalid_release_config,
           details: {name, :assemble_step_after_tar}
         )}

      true ->
        :ok
    end
  end

  defp config_provider_registered?(providers) when is_list(providers) do
    Enum.any?(providers, fn
      {ConfigProvider, opts} -> Keyword.keyword?(opts)
      _other -> false
    end)
  end

  defp config_provider_registered?(_other), do: false

  defp assemble_step?(step) when is_function(step, 1) do
    info = Function.info(step)
    Keyword.get(info, :module) == __MODULE__ and Keyword.get(info, :name) == :assemble
  end

  defp assemble_step?(_other), do: false

  defp upsert_content!(path, fence) do
    case build_fenced_content(path, fence, false) do
      {:ok, content} -> content
      {:error, err} -> raise err
    end
  end

  defp build_fenced_content(path, fence, force?) do
    case File.read(path) do
      {:ok, existing} ->
        apply_fence_update(path, existing, fence, force?)

      {:error, _reason} ->
        {:ok, IO.iodata_to_binary([fence.header, fence.block, "\n"])}
    end
  end

  defp apply_fence_update(path, existing, fence, force?) do
    scan = scan_fences(existing, fence)

    cond do
      not is_nil(scan.drift) and not force? ->
        {:error, Error.exception(reason: :release_file_drift, details: {scan.drift, path})}

      not scan.inserted ->
        {:ok, append_block(render_lines(scan.acc), fence.block)}

      true ->
        trimmed =
          scan.acc
          |> render_lines()
          |> String.trim_trailing()

        {:ok, trimmed <> "\n"}
    end
  end

  defp verify_file(path, fence) do
    case File.read(path) do
      {:ok, existing} ->
        verify_scanned_content(path, scan_fences(existing, fence), fence.block)

      {:error, _reason} ->
        {:error, Error.exception(reason: :release_file_missing, details: path)}
    end
  end

  defp verify_scanned_content(path, %{drift: drift}, _expected) when not is_nil(drift) do
    {:error, Error.exception(reason: :release_file_drift, details: {drift, path})}
  end

  defp verify_scanned_content(path, %{inserted: true, block_lines: lines}, expected) do
    if render_lines(lines) == expected do
      :ok
    else
      {:error, Error.exception(reason: :release_file_drift, details: path)}
    end
  end

  defp verify_scanned_content(path, %{inserted: false}, _expected) do
    {:error, Error.exception(reason: :release_file_drift, details: path)}
  end

  defp scan_fences("", _fence) do
    %{in_block: false, inserted: false, drift: nil, block_lines: [], acc: []}
  end

  defp scan_fences(existing, fence) do
    init = %{in_block: false, inserted: false, drift: nil, block_lines: [], acc: []}

    final =
      existing
      |> String.split("\n")
      |> Enum.reduce(init, fn line, st ->
        step_fence_line(String.trim(line), line, fence, st)
      end)

    finalize_scan(final)
  end

  defp finalize_scan(%{in_block: true, drift: nil} = st) do
    %{st | drift: :unclosed_block}
  end

  defp finalize_scan(st), do: st

  defp step_fence_line(trimmed, line, fence, %{in_block: false} = st) do
    cond do
      trimmed == fence.begin_mark and not st.inserted ->
        %{st | in_block: true, inserted: true, block_lines: [line], acc: [fence.block | st.acc]}

      trimmed == fence.begin_mark ->
        %{st | in_block: true, drift: first_drift(st.drift, :duplicate_markers)}

      trimmed == fence.end_mark ->
        reason = if st.inserted, do: :duplicate_markers, else: :orphaned_end_marker
        %{st | drift: first_drift(st.drift, reason)}

      true ->
        %{st | acc: [line | st.acc]}
    end
  end

  defp step_fence_line(trimmed, line, fence, %{in_block: true} = st) do
    cond do
      trimmed == fence.begin_mark ->
        %{st | drift: first_drift(st.drift, :duplicate_markers)}

      trimmed == fence.end_mark ->
        %{st | in_block: false, block_lines: [line | st.block_lines]}

      true ->
        %{st | block_lines: [line | st.block_lines]}
    end
  end

  defp first_drift(nil, next), do: next
  defp first_drift(existing, _next), do: existing

  defp render_lines(reversed_lines) do
    reversed_lines
    |> Enum.reverse()
    |> Enum.join("\n")
  end

  defp append_block(text, block) do
    case String.trim_trailing(text) do
      "" -> block <> "\n"
      trimmed -> IO.iodata_to_binary([trimmed, "\n\n", block, "\n"])
    end
  end
end
