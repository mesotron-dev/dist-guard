defmodule DistGuard.ReleaseAndTasksTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias DistGuard.ConfigProvider
  alias DistGuard.Cookie
  alias DistGuard.Error
  alias DistGuard.Release
  alias Mix.Shell.Process, as: ProcessShell
  alias Mix.Tasks.DistGuard.Check, as: CheckTask
  alias Mix.Tasks.DistGuard.Init, as: InitTask

  setup do
    tmp_dir =
      Path.join(System.tmp_dir!(), "dg_rel_test_#{System.unique_integer([:positive])}")

    orig_bind = Application.get_env(:kernel, :inet_dist_use_interface)
    File.mkdir_p!(tmp_dir)

    on_exit(fn ->
      restore_bind_env(orig_bind)
      File.rm_rf!(tmp_dir)
    end)

    {:ok, tmp_dir: tmp_dir, rel_dir: Path.join(tmp_dir, "rel")}
  end

  defp restore_bind_env(nil), do: Application.delete_env(:kernel, :inet_dist_use_interface)
  defp restore_bind_env(val), do: Application.put_env(:kernel, :inet_dist_use_interface, val)

  describe "DistGuard.ConfigProvider" do
    test "validates serializable opts, enforces RELEASE_DISTRIBUTION=none, and guards :kernel" do
      assert_raise Error, ~r/invalid_config_provider_opts/, fn ->
        ConfigProvider.init([:not_kw])
      end

      assert_raise Error, ~r/unknown_config_provider_keys/, fn ->
        ConfigProvider.init(alive_fn: fn -> false end)
      end

      assert_raise Error, ~r/configure_kernel/, fn ->
        ConfigProvider.init(configure_kernel: :yes)
      end

      assert_raise Error, ~r/bind_ips/, fn ->
        ConfigProvider.init(bind_ips: ["127.0.0.1"])
      end

      live_merged = ConfigProvider.load([my_app: [port: 4000]], ConfigProvider.init([]))
      assert live_merged[:dist_guard][:policy][:check_epmd] == true
      assert live_merged[:kernel] == nil

      valid_cookie = DistGuard.generate_cookie()
      state = ConfigProvider.init(validate_cookie: true)

      for allowed <- [nil, "", "none"] do
        env_probe = fn
          "RELEASE_DISTRIBUTION" -> allowed
          "RELEASE_COOKIE" -> valid_cookie
        end

        merged =
          ConfigProvider.load(
            [my_app: [port: 4000]],
            state,
            env_fn: env_probe,
            alive_fn: fn -> false end,
            cookie_fn: fn -> :nocookie end
          )

        assert merged[:kernel] == nil
        assert merged[:dist_guard][:policy][:check_epmd] == true
        assert merged[:dist_guard][:policy][:validate_cookie] == true
        refute Keyword.has_key?(merged[:dist_guard][:policy], :bind_ips)
      end

      ipv6 = {0, 0, 0, 0, 0, 0, 0, 1}
      ipv4_cfg = [dist_guard: [policy: [bind_ips: [{127, 0, 0, 1}]]]]
      override_state = ConfigProvider.init(bind_ips: [ipv6], configure_kernel: true)

      override_merged =
        ConfigProvider.load(
          ipv4_cfg,
          override_state,
          env_fn: fn _ -> nil end,
          alive_fn: fn -> false end
        )

      assert override_merged[:kernel][:connect_all] == false
      assert override_merged[:kernel][:dist_auto_connect] == :never
      assert override_merged[:kernel][:inet_dist_use_interface] == ipv6
      assert override_merged[:dist_guard][:policy][:bind_ips] == [ipv6]

      inherit_cfg = [dist_guard: [policy: [bind_ips: [ipv6]]]]
      inherit_state = ConfigProvider.init(configure_kernel: true)

      inherit_merged =
        ConfigProvider.load(
          inherit_cfg,
          inherit_state,
          env_fn: fn _ -> nil end,
          alive_fn: fn -> false end
        )

      assert inherit_merged[:kernel][:inet_dist_use_interface] == ipv6
      assert inherit_merged[:dist_guard][:policy][:bind_ips] == [ipv6]

      for forbidden <- ["sname", "name"] do
        assert_raise Error, ~r/Erlang distribution is active/, fn ->
          ConfigProvider.load(
            [],
            state,
            env_fn: fn "RELEASE_DISTRIBUTION" -> forbidden end
          )
        end
      end

      assert_raise Error, ~r/node_alive/, fn ->
        ConfigProvider.load(
          [],
          state,
          env_fn: fn _ -> "none" end,
          alive_fn: fn -> true end,
          node_fn: fn -> :"rogue@127.0.0.1" end
        )
      end

      assert_raise Error, ~r/invalid distribution cookie/, fn ->
        ConfigProvider.load(
          [],
          state,
          env_fn: fn
            "RELEASE_DISTRIBUTION" -> "none"
            "RELEASE_COOKIE" -> "short-secret"
          end,
          alive_fn: fn -> false end,
          cookie_fn: fn -> :nocookie end
        )
      end
    end
  end

  describe "DistGuard.release/2 and Release.verify_config/2" do
    test "composes hardened release definitions and validates configuration invariants" do
      default_rel = DistGuard.release()
      assert default_rel[:steps] == [:assemble, &Release.assemble/1]
      assert default_rel[:config_providers] == [{ConfigProvider, []}]
      assert :ok = Cookie.validate(default_rel[:cookie])

      assert_raise Error, ~r/invalid_release_opts/, fn ->
        DistGuard.release([:not_kw])
      end

      assert_raise Error, ~r/unknown_config_provider_keys/, fn ->
        DistGuard.release([], bogus_provider_opt: true)
      end

      bare_atom_rel =
        DistGuard.release([config_providers: [ConfigProvider]], validate_cookie: true)

      assert bare_atom_rel[:config_providers] == [
               ConfigProvider,
               {ConfigProvider, [validate_cookie: true]}
             ]

      custom_step = fn rel -> rel end

      tar_rel =
        DistGuard.release(
          [
            steps: [:assemble, custom_step, :tar],
            config_providers: [{ConfigProvider, [validate_cookie: true]}],
            cookie: "preconfigured_custom_cookie_value_123456"
          ],
          validate_cookie: true
        )

      assert tar_rel[:steps] == [:assemble, custom_step, &Release.assemble/1, :tar]
      assert tar_rel[:config_providers] == [{ConfigProvider, [validate_cookie: true]}]
      assert tar_rel[:cookie] == "preconfigured_custom_cookie_value_123456"

      idempotent_rel = Release.config(tar_rel)
      assert idempotent_rel[:steps] == tar_rel[:steps]

      assert :ok =
               Release.verify_config(
                 [app_a: default_rel, app_b: fn -> tar_rel end],
                 require_assemble_step: true
               )

      assert {:error, %Error{reason: :invalid_policy, details: {:invalid_options, [:not_kw]}}} =
               Release.verify_config(nil, [:not_kw])

      assert {:error, %Error{reason: :invalid_policy}} =
               Release.verify_config(nil, bogus_opt: true)

      assert {:error, %Error{reason: :invalid_policy}} =
               Release.verify_config([app_a: default_rel], require_assemble_step: :yes)

      assert {:error, %Error{reason: :invalid_release_config, details: :no_releases_configured}} =
               Release.verify_config(nil)

      assert {:error, %Error{reason: :invalid_release_config, details: :no_releases_configured}} =
               Release.verify_config([])

      assert {:error,
              %Error{reason: :invalid_release_config, details: {:bad, :missing_config_provider}}} =
               Release.verify_config(bad: [config_providers: [ConfigProvider]])

      assert {:error,
              %Error{reason: :invalid_release_config, details: {:bad, :missing_config_provider}}} =
               Release.verify_config(bad: [config_providers: [{:other, []}]])

      assert {:error,
              %Error{reason: :invalid_release_config, details: {:bad, :missing_config_provider}}} =
               Release.verify_config(bad: [config_providers: :invalid])

      assert {:error,
              %Error{reason: :invalid_release_config, details: {:bad, :missing_assemble_step}}} =
               Release.verify_config(
                 [
                   bad: [
                     config_providers: [{ConfigProvider, []}],
                     steps: [:assemble, custom_step]
                   ]
                 ],
                 require_assemble_step: true
               )

      assert {:error,
              %Error{reason: :invalid_release_config, details: {:bad, :assemble_step_after_tar}}} =
               Release.verify_config(
                 bad: [
                   config_providers: [{ConfigProvider, []}],
                   steps: [:assemble, :tar, &Release.assemble/1]
                 ]
               )
    end
  end

  describe "Release templates and assemble/1" do
    test "validates template options and renders IPv4 and IPv6 lockdown blocks",
         %{tmp_dir: tmp_dir, rel_dir: rel_dir} do
      assert Release.env_sh_block() =~ "RELEASE_DISTRIBUTION"
      assert Release.vm_args_block() =~ "-kernel connect_all false"
      refute Release.vm_args_block() =~ "-proto_dist inet6_tcp"

      assert {:error, %Error{reason: :invalid_policy, details: {:invalid_options, [:not_kw]}}} =
               DistGuard.write_templates(rel_dir, [:not_kw])

      assert {:error, %Error{reason: :invalid_policy, details: {:invalid_options, [:not_kw]}}} =
               DistGuard.verify_templates(rel_dir, [:not_kw])

      assert {:error, %Error{reason: :invalid_policy}} =
               DistGuard.write_templates(rel_dir, unknown_opt: true)

      assert {:error, %Error{reason: :invalid_policy}} =
               DistGuard.write_templates(rel_dir, force: :yes)

      assert {:error, %Error{reason: :invalid_policy}} =
               DistGuard.write_templates(rel_dir, policy: [:not_kw])

      assert {:error, %Error{reason: :invalid_policy}} =
               DistGuard.write_templates(rel_dir, policy: :not_a_list)

      assert {:error, %Error{reason: :invalid_policy}} =
               DistGuard.write_templates(rel_dir, policy: [mode: :bogus])

      assert {:error, %Error{reason: :invalid_policy}} =
               DistGuard.verify_templates(rel_dir, policy: [mode: :bogus])

      assert {:error, %Error{reason: :release_file_missing}} =
               DistGuard.verify_templates(rel_dir)

      File.cd!(tmp_dir, fn ->
        {:ok, _} = DistGuard.write_templates()
        assert :ok = DistGuard.verify_templates()
      end)

      ipv6_opts = [policy: [bind_ips: [{0, 0, 0, 0, 0, 0, 0, 1}]]]
      {:ok, ipv6_paths} = DistGuard.write_templates(rel_dir, ipv6_opts)
      assert File.read!(ipv6_paths.env_sh) =~ "ERL_EPMD_ADDRESS:-::1"
      assert File.read!(ipv6_paths.vm_args) =~ "-proto_dist inet6_tcp"
      assert File.read!(ipv6_paths.vm_args) =~ "{0,0,0,0,0,0,0,1}"
      assert :ok = DistGuard.verify_templates(rel_dir, ipv6_opts)
    end

    test "detects fence drift and repairs without clobbering custom lines under force: true",
         %{rel_dir: rel_dir} do
      {:ok, paths} = DistGuard.write_templates(rel_dir)

      File.write!(paths.env_sh, "#!/bin/sh\n# BEGIN DIST_GUARD_NOTES\nexport KEEP=\"1\"\n")

      assert {:error, %Error{reason: :release_file_drift}} =
               Release.verify_templates(rel_dir)

      {:ok, _} = Release.write_templates(rel_dir)
      assert :ok = Release.verify_templates(rel_dir)
      assert File.read!(paths.env_sh) =~ "# BEGIN DIST_GUARD_NOTES"

      File.write!(
        paths.env_sh,
        "#!/bin/sh\n# BEGIN DIST_GUARD\nmodified\n# END DIST_GUARD\n"
      )

      assert {:error, %Error{reason: :release_file_drift}} =
               Release.verify_templates(rel_dir)

      {:ok, _} = Release.write_templates(rel_dir)
      File.write!(paths.vm_args, "+pc unicode\n## BEGIN DIST_GUARD\nunclosed_drift\n")

      assert {:error, %Error{reason: :release_file_drift, details: {:unclosed_block, _}}} =
               Release.verify_templates(rel_dir)

      assert {:error, %Error{reason: :release_file_drift, details: {:unclosed_block, _}}} =
               Release.write_templates(rel_dir)

      {:ok, _} = DistGuard.write_templates(rel_dir, force: true)
      assert :ok = Release.verify_templates(rel_dir)

      dup_content =
        "#!/bin/sh\nexport TOP=\"1\"\n# BEGIN DIST_GUARD\n# BEGIN DIST_GUARD\na\n" <>
          "# END DIST_GUARD\nexport MID=\"2\"\n# BEGIN DIST_GUARD\nb\n# END DIST_GUARD\n" <>
          "# END DIST_GUARD\nexport BOT=\"3\"\n"

      File.write!(paths.env_sh, dup_content)

      assert {:error, %Error{reason: :release_file_drift, details: {:duplicate_markers, _}}} =
               Release.write_templates(rel_dir)

      {:ok, _} = Release.write_templates(rel_dir, force: true)
      assert :ok = Release.verify_templates(rel_dir)
      repaired_env = File.read!(paths.env_sh)
      assert repaired_env =~ "export TOP=\"1\""
      assert repaired_env =~ "export MID=\"2\""
      assert repaired_env =~ "export BOT=\"3\""

      File.write!(paths.env_sh, "# END DIST_GUARD\n")

      assert {:error, %Error{reason: :release_file_drift, details: {:orphaned_end_marker, _}}} =
               Release.write_templates(rel_dir)

      {:ok, _} = Release.write_templates(rel_dir, force: true)
      assert :ok = Release.verify_templates(rel_dir)

      File.write!(paths.vm_args, "")
      {:ok, _} = Release.write_templates(rel_dir)
      assert :ok = Release.verify_templates(rel_dir)
    end

    test "assemble/1 derives IPv4 and IPv6 bind_ips from ConfigProvider configuration",
         %{tmp_dir: tmp_dir} do
      v4_dir = Path.join(tmp_dir, "assembled_v4")
      File.mkdir_p!(v4_dir)
      v4_release = %{name: :demo, version: "0.1.0", version_path: v4_dir}
      assert ^v4_release = Release.assemble(v4_release)
      assert File.read!(Path.join(v4_dir, "env.sh")) =~ "127.0.0.1"
      assert File.read!(Path.join(v4_dir, "vm.args")) =~ "{127,0,0,1}"

      v6_dir = Path.join(tmp_dir, "assembled_v6")
      File.mkdir_p!(v6_dir)

      v6_release = %{
        name: :demo_v6,
        version: "0.1.0",
        version_path: v6_dir,
        config_providers: [
          :other_provider,
          {ConfigProvider, [bind_ips: [{0, 0, 0, 0, 0, 0, 0, 1}]]}
        ]
      }

      assert ^v6_release = Release.assemble(v6_release)
      assert File.read!(Path.join(v6_dir, "env.sh")) =~ "ERL_EPMD_ADDRESS:-::1"
      assert File.read!(Path.join(v6_dir, "vm.args")) =~ "-proto_dist inet6_tcp"
      assert File.read!(Path.join(v6_dir, "vm.args")) =~ "{0,0,0,0,0,0,0,1}"

      File.write!(Path.join(v6_dir, "vm.args"), "## BEGIN DIST_GUARD\nbroken\n")

      assert_raise Error, ~r/malformed DIST_GUARD block/, fn ->
        Release.assemble(v6_release)
      end
    end
  end

  describe "Mix tasks dist_guard.init and dist_guard.check" do
    test "validates CLI flags, IPv4/IPv6 --bind-ip options, and release posture",
         %{rel_dir: rel_dir} do
      prev_shell = Mix.shell()
      Mix.shell(ProcessShell)
      on_exit(fn -> Mix.shell(prev_shell) end)

      assert_raise Mix.Error, ~r/required release file is missing/, fn ->
        capture_io(fn -> CheckTask.run(["--rel-dir", rel_dir]) end)
      end

      assert :ok = InitTask.run(["--rel-dir", rel_dir, "--bind-ip", "::1"])
      assert_received {:mix_shell, :info, ["Configured DistGuard" <> _]}

      Application.delete_env(:kernel, :inet_dist_use_interface)

      ipv6_out =
        capture_io(fn ->
          CheckTask.run(["--rel-dir", rel_dir, "--bind-ip", "::1", "--format", "text"])
        end)

      assert ipv6_out =~ "compliant=true"
      assert ipv6_out =~ "release_files=ok"

      Application.put_env(:kernel, :inet_dist_use_interface, {127, 0, 0, 1})

      File.write!(Path.join(rel_dir, "env.sh.eex"), "# BEGIN DIST_GUARD\nunclosed\n")

      assert_raise Mix.Error, ~r/pass --force to repair/, fn ->
        InitTask.run(["--rel-dir", rel_dir])
      end

      assert :ok = InitTask.run(["--rel-dir", rel_dir, "--force"])

      text_out =
        capture_io(fn ->
          CheckTask.run(["--rel-dir", rel_dir, "--format", "text"])
        end)

      assert text_out =~ "compliant=true"
      assert text_out =~ "release_files=ok"

      valid_project = [releases: [demo: fn -> DistGuard.release() end]]

      json_out =
        capture_io(fn ->
          CheckTask.run(
            ["--skip-rel", "--check-releases", "--format", "json"],
            valid_project
          )
        end)

      decoded = JSON.decode!(json_out)
      assert decoded["compliant"] == true
      assert decoded["release_files"] == "skipped"
      assert decoded["release_config"] == "ok"

      assert_raise Mix.Error, ~r/missing required DistGuard options/, fn ->
        capture_io(fn -> CheckTask.run(["--skip-rel", "--check-releases"]) end)
      end

      assert_raise Mix.Error, ~r/DistGuard runtime check failed/, fn ->
        capture_io(fn -> CheckTask.run(["--skip-rel", "--strict", "--validate-cookie"]) end)
      end

      assert_raise Mix.Error, ~r/Invalid options/, fn -> InitTask.run(["--bogus"]) end
      assert_raise Mix.Error, ~r/Unexpected arguments/, fn -> InitTask.run(["extra_pos"]) end
      assert_raise Mix.Error, ~r/Invalid --bind-ip/, fn -> InitTask.run(["--bind-ip", "bad"]) end
      assert_raise Mix.Error, ~r/Invalid options/, fn -> CheckTask.run(["--bogus"]) end
      assert_raise Mix.Error, ~r/Unexpected arguments/, fn -> CheckTask.run(["extra_pos"]) end
      assert_raise Mix.Error, ~r/Invalid --bind-ip/, fn -> CheckTask.run(["--bind-ip", "bad"]) end
      assert_raise Mix.Error, ~r/Invalid --format/, fn -> CheckTask.run(["--format", "yaml"]) end

      Application.put_env(:kernel, :inet_dist_use_interface, {0, 0, 0, 0})

      assert_raise Mix.Error, ~r/DistGuard runtime check failed/, fn ->
        capture_io(fn -> CheckTask.run(["--skip-rel"]) end)
      end
    end
  end
end
