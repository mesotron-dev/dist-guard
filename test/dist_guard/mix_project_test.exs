defmodule DistGuard.MixProjectTest do
  use ExUnit.Case, async: true

  alias DistGuard.MixProject

  test "verifies Hex metadata, Elixir 1.20+ requirement, CI aliases, and zero runtime deps" do
    config = MixProject.project()
    app = MixProject.application()
    cli = MixProject.cli()
    aliases = MixProject.aliases()

    assert config[:app] == :dist_guard
    assert config[:version] == "0.1.0"
    assert config[:elixir] == "~> 1.20"
    assert config[:dialyzer][:flags] == [:error_handling, :missing_return, :unmatched_returns]
    assert app[:extra_applications] == [:crypto]
    assert app[:mod] == {DistGuard.Application, []}
    assert cli[:preferred_envs][:ci] == :test
    assert Keyword.has_key?(aliases, :ci)
    refute "hex.build" in aliases[:ci]

    runtime_deps =
      Enum.reject(config[:deps], fn {_app, _req, opts} ->
        Keyword.get(opts, :runtime, true) == false
      end)

    assert runtime_deps == []
    assert config[:package][:licenses] == ["Apache-2.0"]
    assert "lib" in config[:package][:files]
    assert ".formatter.exs" in config[:package][:files]
    refute "priv" in config[:package][:files]
    refute List.keymember?(config[:deps], :benchee, 0)
  end
end
