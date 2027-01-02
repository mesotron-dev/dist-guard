defmodule DistGuard.LiveVmLockdownTest do
  use ExUnit.Case, async: true

  alias DistGuard.Policy
  alias DistGuard.Release

  test "boots child BEAM VMs with IPv4 and IPv6 vm.args blocks and verifies posture" do
    v4_decoded = run_child_vm_probe(Policy.new!(), "check_epmd: true")

    assert v4_decoded["compliant"] == true
    assert v4_decoded["alive"] == false
    assert v4_decoded["proto_dist"] == "inet_tcp"
    assert v4_decoded["start_epmd"] == false
    assert v4_decoded["connect_all"] == false
    assert v4_decoded["dist_auto_connect"] == "never"
    assert v4_decoded["bind_interface"] == "127.0.0.1"

    v6_policy = Policy.new!(bind_ips: [{0, 0, 0, 0, 0, 0, 0, 1}])
    v6_opts_code = "check_epmd: true, bind_ips: [{0, 0, 0, 0, 0, 0, 0, 1}]"
    v6_decoded = run_child_vm_probe(v6_policy, v6_opts_code)

    assert v6_decoded["compliant"] == true
    assert v6_decoded["alive"] == false
    assert v6_decoded["proto_dist"] == "inet6_tcp"
    assert v6_decoded["start_epmd"] == false
    assert v6_decoded["connect_all"] == false
    assert v6_decoded["dist_auto_connect"] == "never"
    assert v6_decoded["bind_interface"] == "::1"
  end

  defp run_child_vm_probe(policy, opts_code) do
    elixir_bin = System.find_executable("elixir")
    assert is_binary(elixir_bin)

    pa_args = build_pa_args()
    vm_flags = extract_vm_flags(Release.vm_args_block(policy))

    probe_expr = """
    opts = [#{opts_code}]
    {:ok, pre_audit} = DistGuard.audit(opts)
    true = pre_audit.compliant
    {:ok, enforced} = DistGuard.enforce(opts)
    IO.puts(DistGuard.Audit.to_json(enforced))
    """

    {out, 0} =
      System.cmd(
        elixir_bin,
        pa_args ++ ["--erl", vm_flags, "-e", probe_expr],
        stderr_to_stdout: true
      )

    trimmed = String.trim(out)

    trimmed
    |> String.split("\n")
    |> List.last()
    |> JSON.decode!()
  end

  defp build_pa_args do
    rev =
      for dir <- :code.get_path(),
          str = List.to_string(dir),
          String.contains?(str, "_build"),
          reduce: [] do
        acc -> [str, "-pa" | acc]
      end

    Enum.reverse(rev)
  end

  defp extract_vm_flags(block) do
    block
    |> String.split("\n", trim: true)
    |> Enum.reject(&String.starts_with?(&1, "#"))
    |> Enum.join(" ")
  end
end
