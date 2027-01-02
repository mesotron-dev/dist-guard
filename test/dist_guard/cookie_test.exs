defmodule DistGuard.CookieTest do
  use ExUnit.Case, async: true

  alias DistGuard.Cookie
  alias DistGuard.Error

  doctest DistGuard.Cookie

  @valid_32 "0123456789abcdef0123456789abcdef"

  describe "generate/0" do
    test "produces distinct 43-byte Base64URL cookies that pass validation" do
      first = Cookie.generate()
      second = Cookie.generate()

      assert byte_size(first) == 43
      assert first != second
      assert Cookie.valid?(first)
      assert :ok = Cookie.validate(first)
    end
  end

  describe "valid?/1 and validate/1" do
    test "accepts valid binary and atom cookies at 32- and 255-byte boundaries" do
      max_cookie = String.pad_trailing(@valid_32, 255, "z")

      assert Cookie.valid?(@valid_32)
      assert :ok = Cookie.validate(@valid_32)
      assert :ok = Cookie.validate(:"0123456789abcdef0123456789abcdef")
      assert :ok = Cookie.validate(max_cookie)
    end

    test "rejects unset sentinels and booleans as :missing" do
      for sentinel <- [nil, false, true, :nocookie, ""] do
        refute Cookie.valid?(sentinel)
        assert {:error, :missing} = Cookie.validate(sentinel)
      end
    end

    test "redacts non-cookie terms without echoing raw input" do
      secret_charlist = ~c"0123456789abcdef0123456789abcdef"

      refute Cookie.valid?(secret_charlist)
      assert {:error, :invalid_type} = Cookie.validate(secret_charlist)
      assert {:error, :invalid_type} = Cookie.validate({:cookie, @valid_32})
    end

    test "enforces 32-byte lower bound and 255-byte ERTS atom upper bound" do
      short_31 = binary_part(@valid_32, 0, 31)
      long_256 = String.pad_trailing(@valid_32, 256, "z")

      assert {:error, {:too_short, 31}} = Cookie.validate(short_31)
      assert {:error, {:exceeds_atom_limit, 256}} = Cookie.validate(long_256)
    end

    test "rejects whitespace, control chars, non-ASCII, and forbidden shell/vm.args bytes" do
      prefix = "0123456789abcdef0123456789abcde"

      for bad_suffix <- [" ", "\n", "\x7F", "é", "\"", "'", "\\", "$", "`", "#"] do
        assert {:error, :unsafe_characters} = Cookie.validate(prefix <> bad_suffix)
      end
    end

    test "enforces minimum 8 distinct bytes and prioritizes unsafe character errors" do
      seven_distinct = String.duplicate("1234567", 5)
      eight_distinct = String.duplicate("12345678", 4)
      low_diversity_with_trailing_unsafe = String.duplicate("a", 31) <> "$"

      assert {:error, :low_diversity} = Cookie.validate(seven_distinct)
      assert :ok = Cookie.validate(eight_distinct)
      assert {:error, :unsafe_characters} = Cookie.validate(low_diversity_with_trailing_unsafe)
    end
  end

  describe "validate!/1" do
    test "returns :ok on valid cookies and raises redacted DistGuard.Error on invalid input" do
      assert :ok = Cookie.validate!(@valid_32)
      invalid_charlist = erased(~c"leaked_charlist_secret_material_12345")

      err =
        assert_raise Error, fn ->
          Cookie.validate!(invalid_charlist)
        end

      assert err.reason == :invalid_cookie
      assert err.details == :invalid_type
      refute Exception.message(err) =~ "leaked_charlist"
    end
  end

  describe "resolve/2" do
    test "prefers active node cookie atom normalized to string over RELEASE_COOKIE" do
      assert Cookie.resolve(:live_cookie, "env_cookie") == "live_cookie"
      assert Cookie.resolve(:live_cookie, nil) == "live_cookie"
      assert Cookie.resolve(:live_cookie, "") == "live_cookie"
    end

    test "falls back to non-empty RELEASE_COOKIE when node cookie is unset or boolean" do
      for unset_atom <- [nil, :nocookie, false, true] do
        assert Cookie.resolve(unset_atom, "env_cookie") == "env_cookie"
        assert Cookie.resolve(unset_atom, "") == nil
        assert Cookie.resolve(unset_atom, nil) == nil
      end
    end

    test "raises FunctionClauseError on invalid argument types" do
      bad_node_cookie = erased("not_an_atom")
      bad_env_cookie = erased(123)

      assert_raise FunctionClauseError, fn -> Cookie.resolve(bad_node_cookie, nil) end
      assert_raise FunctionClauseError, fn -> Cookie.resolve(:live_cookie, bad_env_cookie) end
    end
  end

  describe "fingerprint/1" do
    test "returns identical sha256 digest for matching atom and string cookies" do
      expected = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

      assert Cookie.fingerprint(:abc) == expected
      assert Cookie.fingerprint("abc") == expected
    end

    test "returns nil for nil, empty binary, :nocookie, and booleans" do
      for unset <- [nil, "", :nocookie, false, true] do
        assert Cookie.fingerprint(unset) == nil
      end
    end
  end

  defp erased(term) do
    bin = :erlang.term_to_binary(term)
    :erlang.binary_to_term(bin)
  end
end
