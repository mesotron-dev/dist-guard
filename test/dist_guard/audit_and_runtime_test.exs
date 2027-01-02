defmodule DistGuard.AuditAndRuntimeTest do
  use ExUnit.Case, async: false

  alias DistGuard.Application, as: GuardApp
  alias DistGuard.Audit
  alias DistGuard.Digest
  alias DistGuard.Error
  alias DistGuard.Policy
  alias DistGuard.Runtime

  setup do
    orig_connect = Application.get_env(:kernel, :connect_all)
    orig_auto = Application.get_env(:kernel, :dist_auto_connect)
    orig_bind = Application.get_env(:kernel, :inet_dist_use_interface)
    orig_enforce = Application.get_env(:dist_guard, :enforce_on_start)

    on_exit(fn ->
      restore_env(:kernel, :connect_all, orig_connect)
      restore_env(:kernel, :dist_auto_connect, orig_auto)
      restore_env(:kernel, :inet_dist_use_interface, orig_bind)
      restore_env(:dist_guard, :enforce_on_start, orig_enforce)
    end)

    :ok
  end

  defp restore_env(app, key, nil), do: Application.delete_env(app, key)
  defp restore_env(app, key, val), do: Application.put_env(app, key, val)

  describe "DistGuard.Audit" do
    test "audits compliant and non-compliant VM states, cookies, and UTF-8 JSON" do
      {:ok, live_report} = DistGuard.audit()
      assert live_report.compliant == true
      assert %Audit{} = Audit.run(Policy.new!())

      strict_opts = [
        check_epmd: true,
        require_bind: true,
        validate_cookie: true
      ]

      bad_probes = [
        alive_fn: fn -> true end,
        node_fn: fn -> :"exposed@0.0.0.0" end,
        init_arg_fn: fn
          :proto_dist -> {:ok, [[~c"inet_tcp"]]}
          :start_epmd -> :error
          :connect_all -> :error
        end,
        kernel_env_fn: fn
          :connect_all -> true
          :dist_auto_connect -> {:custom, :mode}
          :inet_dist_use_interface -> {0, 0, 0, 0}
        end,
        cookie_fn: fn -> :short_cookie end,
        sys_env_fn: fn _ -> nil end
      ]

      {:ok, bad_report} = DistGuard.audit(strict_opts, bad_probes)
      assert bad_report.compliant == false
      assert bad_report.cookie_fingerprint == Digest.sha256("short_cookie")

      assert bad_report.violations == [
               :distribution_active,
               :epmd_enabled,
               :unsafe_connect_all,
               :unsafe_auto_connect,
               :unsafe_bind_interface,
               :invalid_cookie
             ]

      decoded = JSON.decode!(Audit.to_json(bad_report))
      assert decoded["compliant"] == false
      assert decoded["bind_interface"] == "0.0.0.0"
      assert decoded["dist_auto_connect"] == "{:custom, :mode}"

      strong_cookie = DistGuard.generate_cookie()

      env_cookie_probes = [
        alive_fn: fn -> false end,
        node_fn: fn -> :nonode@nohost end,
        init_arg_fn: fn
          :start_epmd -> {:ok, [[~c"false"], []]}
          _ -> :error
        end,
        kernel_env_fn: fn
          :connect_all -> false
          :dist_auto_connect -> :never
          :inet_dist_use_interface -> {127, 0, 0, 1}
        end,
        cookie_fn: fn -> :nocookie end,
        sys_env_fn: fn
          "RELEASE_COOKIE" -> strong_cookie
          "ERL_EPMD_ADDRESS" -> "127.0.0.1"
        end
      ]

      {:ok, env_cookie_report} = DistGuard.audit(strict_opts, env_cookie_probes)
      assert env_cookie_report.compliant == true
      assert env_cookie_report.cookie_fingerprint == Digest.sha256(strong_cookie)
    end

    test "handles relaxed policies, malformed bind terms, and -proto_dist family mismatches" do
      relaxed_opts = [lock_kernel: false, require_bind: false]

      relaxed_probes = [
        alive_fn: fn -> false end,
        node_fn: fn -> :nonode@nohost end,
        init_arg_fn: fn
          :proto_dist -> {:ok, [[~c"custom_dist"]]}
          :start_epmd -> {:ok, [[~c"false"]]}
          _ -> :error
        end,
        kernel_env_fn: fn
          :connect_all -> true
          :dist_auto_connect -> :once
          :inet_dist_use_interface -> {99_999, 1}
        end,
        sys_env_fn: fn _ -> nil end
      ]

      {:ok, bad_tuple_report} = DistGuard.audit(relaxed_opts, relaxed_probes)
      assert bad_tuple_report.violations == [:unsafe_auto_connect, :unsafe_bind_interface]
      assert Audit.to_map(bad_tuple_report).bind_interface == "{99999, 1}"
      assert Audit.to_map(bad_tuple_report).dist_auto_connect == "once"

      non_tuple_probes =
        Keyword.put(relaxed_probes, :kernel_env_fn, fn
          :inet_dist_use_interface -> :invalid_atom_ip
          _ -> false
        end)

      {:ok, non_tuple_report} = DistGuard.audit(relaxed_opts, non_tuple_probes)
      assert Audit.to_map(non_tuple_report).bind_interface == ":invalid_atom_ip"

      nil_bind_probes = Keyword.put(relaxed_probes, :kernel_env_fn, fn _ -> nil end)
      {:ok, nil_bind_report} = DistGuard.audit(relaxed_opts, nil_bind_probes)
      assert nil_bind_report.compliant == true
      assert Audit.to_map(nil_bind_report).bind_interface == nil
      assert Audit.to_map(nil_bind_report).dist_auto_connect == nil

      ipv6_on_v4_probes = [
        alive_fn: fn -> false end,
        init_arg_fn: fn
          :proto_dist -> {:ok, [[~c"inet_tcp"]]}
          _ -> :error
        end,
        kernel_env_fn: fn
          :connect_all -> false
          :dist_auto_connect -> :never
          :inet_dist_use_interface -> {0, 0, 0, 0, 0, 0, 0, 1}
        end
      ]

      {:ok, v6_mismatch} = DistGuard.audit([], ipv6_on_v4_probes)
      assert v6_mismatch.violations == [:ip_family_mismatch]

      ipv4_on_v6_probes =
        Keyword.merge(ipv6_on_v4_probes,
          init_arg_fn: fn
            :proto_dist -> {:ok, [[~c"inet6_tcp"]]}
            _ -> :error
          end,
          kernel_env_fn: fn
            :connect_all -> false
            :dist_auto_connect -> :never
            :inet_dist_use_interface -> {127, 0, 0, 1}
          end
        )

      {:ok, v4_mismatch} = DistGuard.audit([], ipv4_on_v6_probes)
      assert v4_mismatch.violations == [:ip_family_mismatch]
    end

    test "resolves -connect_all init flag fallback when :kernel env is unset" do
      init_false_probes = [
        alive_fn: fn -> false end,
        node_fn: fn -> :nonode@nohost end,
        init_arg_fn: fn
          :start_epmd -> {:ok, [[~c"false"]]}
          :connect_all -> {:ok, [[~c"false"]]}
          _ -> :error
        end,
        kernel_env_fn: fn
          :connect_all -> nil
          :dist_auto_connect -> :never
          :inet_dist_use_interface -> {127, 0, 0, 1}
        end,
        sys_env_fn: fn _ -> nil end
      ]

      assert {:ok, %Audit{compliant: true, connect_all: false}} =
               DistGuard.audit([check_epmd: true], init_false_probes)

      init_unset_probes =
        Keyword.put(init_false_probes, :init_arg_fn, fn
          :start_epmd -> {:ok, [[~c"false"]]}
          _ -> :error
        end)

      assert {:ok, report} = DistGuard.audit([check_epmd: true], init_unset_probes)
      refute report.compliant
      assert report.connect_all == true
      assert report.violations == [:unsafe_connect_all]
    end
  end

  describe "DistGuard.Runtime" do
    test "locks IPv4/IPv6 :kernel defaults without masking explicit unsafe settings" do
      Application.delete_env(:kernel, :dist_auto_connect)
      Application.delete_env(:kernel, :inet_dist_use_interface)

      assert {:ok, %Audit{compliant: true}} = DistGuard.enforce()
      assert %Audit{compliant: true} = DistGuard.enforce!()
      assert {:ok, %Audit{compliant: true}} = Runtime.enforce(Policy.new!())
      assert %Audit{compliant: true} = Runtime.enforce!(Policy.new!())
      assert Application.get_env(:kernel, :connect_all) == false
      assert Application.get_env(:kernel, :dist_auto_connect) == :never
      assert Application.get_env(:kernel, :inet_dist_use_interface) == {127, 0, 0, 1}

      Application.delete_env(:kernel, :inet_dist_use_interface)

      ipv6_probes = [
        init_arg_fn: fn
          :proto_dist -> {:ok, [[~c"inet6_tcp"]]}
          _ -> :error
        end
      ]

      assert {:ok, %Audit{compliant: true, bind_interface: {0, 0, 0, 0, 0, 0, 0, 1}}} =
               DistGuard.enforce([], [], ipv6_probes)

      Application.put_env(:kernel, :inet_dist_use_interface, {127, 0, 0, 1})
      Application.put_env(:kernel, :dist_auto_connect, :always)
      assert {:error, %Error{reason: :unsafe_auto_connect}} = DistGuard.enforce()

      Application.put_env(:kernel, :dist_auto_connect, :never)
      no_lock_policy = Policy.new!(lock_kernel: false, require_bind: false)
      assert :ok = Runtime.lock_kernel(no_lock_policy)
    end

    test "validates runtime options and enforces violation actions" do
      assert {:error, %Error{reason: :invalid_policy, details: {:unknown_runtime_opts, [:bad]}}} =
               DistGuard.enforce([], bad: true)

      assert {:error, %Error{reason: :invalid_policy, details: {:apply_locks, :yes}}} =
               DistGuard.enforce([], apply_locks: :yes)

      assert {:error, %Error{reason: :unsupported_mode}} = DistGuard.audit(mode: :mtls)
      assert {:error, %Error{reason: :unsupported_mode}} = DistGuard.enforce(mode: :mtls)
      assert_raise Error, fn -> DistGuard.enforce!(mode: :mtls) end

      alive_probes = [
        alive_fn: fn -> true end,
        node_fn: fn -> :"oops@127.0.0.1" end
      ]

      assert {:ok, %Audit{compliant: false}} =
               DistGuard.enforce([on_violation: :report_only], [apply_locks: false], alive_probes)

      assert {:error, %Error{reason: :distribution_active}} =
               DistGuard.enforce([on_violation: :fail_closed], [apply_locks: false], alive_probes)

      assert_raise Error, fn ->
        DistGuard.enforce!([on_violation: :fail_closed], [apply_locks: false], alive_probes)
      end

      alive_flag = :atomics.new(1, [])
      :atomics.put(alive_flag, 1, 1)

      dynamic_probes = [
        alive_fn: fn -> :atomics.get(alive_flag, 1) == 1 end,
        stop_dist_fn: fn ->
          :atomics.put(alive_flag, 1, 0)
          :ok
        end
      ]

      assert {:ok, %Audit{compliant: true, alive: false}} =
               DistGuard.enforce([on_violation: :stop_distribution], [], dynamic_probes)

      :atomics.put(alive_flag, 1, 1)
      residual_probes = Keyword.merge(dynamic_probes, init_arg_fn: fn _ -> :error end)

      assert {:error, %Error{reason: :epmd_enabled}} =
               DistGuard.enforce(
                 [on_violation: :stop_distribution, check_epmd: true],
                 [],
                 residual_probes
               )

      static_probes = [
        alive_fn: fn -> true end,
        stop_dist_fn: fn -> {:error, :not_allowed} end
      ]

      assert {:error, %Error{reason: :distribution_active}} =
               DistGuard.enforce([on_violation: :stop_distribution], [], static_probes)

      epmd_only_probes = [
        alive_fn: fn -> false end,
        init_arg_fn: fn _ -> :error end
      ]

      assert {:error, %Error{reason: :epmd_enabled}} =
               DistGuard.enforce(
                 [on_violation: :stop_distribution, check_epmd: true],
                 [],
                 epmd_only_probes
               )
    end
  end

  describe "DistGuard.Application" do
    test "resolves defaults, registers supervisors, and fails closed on invalid or live states" do
      sup_atom = :dist_guard_test_probe_sup

      {:ok, sup_named} =
        GuardApp.start(:normal,
          enforce_on_start: false,
          supervisor_name: sup_atom
        )

      assert Process.whereis(sup_atom) == sup_named
      Supervisor.stop(sup_named)

      {:ok, sup_defaults} = GuardApp.start(:normal, supervisor_name: nil)
      assert Process.alive?(sup_defaults)
      Supervisor.stop(sup_defaults)

      assert {:error, %Error{reason: :invalid_policy, details: {:enforce_on_start, :invalid}}} =
               GuardApp.start(:normal, enforce_on_start: :invalid, supervisor_name: nil)

      assert {:error, %Error{reason: :unsupported_mode}} =
               GuardApp.start(:normal,
                 enforce_on_start: true,
                 policy: [mode: :mtls],
                 supervisor_name: nil
               )

      assert {:error, %Error{reason: :distribution_active}} =
               GuardApp.start(:normal,
                 enforce_on_start: true,
                 policy: [on_violation: :fail_closed],
                 probes: [alive_fn: fn -> true end],
                 supervisor_name: nil
               )
    end
  end
end
