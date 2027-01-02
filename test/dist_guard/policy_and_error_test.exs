defmodule DistGuard.PolicyAndErrorTest do
  use ExUnit.Case, async: true

  alias DistGuard.Error
  alias DistGuard.Policy

  doctest DistGuard
  doctest DistGuard.Error
  doctest DistGuard.Policy

  describe "DistGuard.Error" do
    test "formats all known error reasons, cookie details, and custom messages" do
      reasons = [
        :distribution_active,
        :epmd_enabled,
        :unsafe_connect_all,
        :unsafe_auto_connect,
        :unsafe_bind_interface,
        :ip_family_mismatch,
        :unsupported_mode,
        :invalid_policy,
        :invalid_digest,
        :invalid_release_config,
        :release_file_missing,
        :release_file_drift,
        :custom_other_reason
      ]

      for reason <- reasons do
        err = Error.exception(reason: reason, details: :probe)
        assert is_binary(Exception.message(err))
        assert Exception.message(err) != ""
      end

      cookie_details = [
        :missing,
        :invalid_type,
        :unsafe_characters,
        :low_diversity,
        {:too_short, 8},
        {:exceeds_atom_limit, 300},
        :custom_cookie_detail
      ]

      for detail <- cookie_details do
        err = Error.exception(reason: :invalid_cookie, details: detail)
        assert Exception.message(err) =~ "invalid distribution cookie"
      end

      override = Error.exception(reason: :invalid_policy, message: "custom msg")
      assert Exception.message(override) == "custom msg"
    end
  end

  describe "DistGuard.Policy" do
    test "constructs valid standalone policy with default and explicit options" do
      assert {:ok, %Policy{mode: :standalone, validate_cookie: false}} = Policy.new()
      default_policy = Policy.new!()
      assert default_policy.mode == :standalone
      assert default_policy.validate_cookie == false
      assert default_policy.transport == %{}

      policy =
        Policy.new!(
          mode: :standalone,
          on_violation: :stop_distribution,
          lock_kernel: true,
          check_epmd: true,
          require_bind: false,
          validate_cookie: true,
          bind_ips: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
          transport: []
        )

      assert policy.schema_version == 1
      assert policy.mode == :standalone
      assert policy.validate_cookie == true
      assert policy.transport == %{}
    end

    test "rejects reserved modes, unknown keys, non-empty transport, and invalid values" do
      for reserved_mode <- [:mtls, :local_mtls, :cluster_mtls, :noise] do
        assert {:error, %Error{reason: :unsupported_mode}} = Policy.new(mode: reserved_mode)
      end

      assert {:error, %Error{reason: :invalid_policy, details: {:invalid_options, [:not_kw]}}} =
               Policy.new([:not_kw])

      assert {:error, %Error{reason: :invalid_policy, details: {:unknown_keys, [:typo_opt]}}} =
               Policy.new(typo_opt: true)

      assert {:error, %Error{reason: :invalid_policy, details: {:transport, [curve: :ed25519]}}} =
               Policy.new(transport: [curve: :ed25519])

      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(mode: :bogus)
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(on_violation: :ignore)
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(lock_kernel: :yes)
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(check_epmd: 1)
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(require_bind: "no")
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(validate_cookie: :strict)
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(bind_ips: [])
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(bind_ips: :any)
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(bind_ips: [{1, 2}])
      assert {:error, %Error{reason: :invalid_policy}} = Policy.new(bind_ips: [{999, 0, 0, 1}])

      assert {:error, %Error{reason: :invalid_policy}} =
               Policy.new(bind_ips: [{127, 0, 0, 1}, {999, 0, 0, 1}])

      assert {:error, %Error{reason: :invalid_policy}} =
               Policy.new(bind_ips: [{127, 0, 0, 1} | :bad])

      assert {:error, %Error{reason: :invalid_policy}} =
               Policy.new(bind_ips: [{0, 0, 0, 0, 0, 0, 0, 99_999}])

      assert_raise Error, fn -> Policy.new!(mode: :mtls) end
    end
  end
end
