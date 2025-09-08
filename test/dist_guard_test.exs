defmodule DistGuardTest do
  use ExUnit.Case
  doctest DistGuard

  test "status is pre-alpha" do
    assert DistGuard.status() == :pre_alpha
  end
end
