defmodule DistGuard.DigestTest do
  use ExUnit.Case, async: true

  alias DistGuard.Digest

  doctest DistGuard.Digest

  @abc_sha256 "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  describe "sha256/1 and compute/1,2" do
    test "formats NIST SHA-256, SHA-384, and SHA-512 lowercase hex digests" do
      assert Digest.sha256("abc") == @abc_sha256
      assert Digest.compute("abc") == @abc_sha256
      assert Digest.compute("abc", :sha256) == @abc_sha256

      sha384 = Digest.compute("abc", :sha384)
      assert String.starts_with?(sha384, "sha384:")
      assert byte_size(sha384) == 7 + 96

      sha512 = Digest.compute("abc", :sha512)
      assert String.starts_with?(sha512, "sha512:")
      assert byte_size(sha512) == 7 + 128
    end
  end

  describe "encode/2, decode/1, and valid?/1" do
    test "round-trips canonical sha256, sha384, and sha512 digests" do
      for {alg, expected_size} <- [sha256: 32, sha384: 48, sha512: 64] do
        raw_input = :crypto.hash(alg, "payload")
        encoded = Digest.encode(raw_input, alg)

        assert encoded == Digest.compute("payload", alg)
        assert Digest.valid?(encoded)
        assert {:ok, {^alg, raw_output}} = Digest.decode(encoded)
        assert raw_output == raw_input
        assert byte_size(raw_output) == expected_size
      end
    end

    test "rejects mismatched raw digest byte sizes in encode/2" do
      assert_raise FunctionClauseError, fn ->
        Digest.encode(:crypto.hash(:sha256, "payload"), :sha384)
      end

      assert_raise FunctionClauseError, fn ->
        Digest.encode("short", :sha256)
      end
    end

    test "rejects wrong lengths and uppercase or non-hex bytes as :invalid_hex" do
      uppercase_sha256 =
        "sha256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"

      non_hex_sha256 =
        "sha256:zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

      for malformed <- [
            "sha256:short",
            "sha384:short",
            "sha512:short",
            uppercase_sha256,
            non_hex_sha256
          ] do
        refute Digest.valid?(malformed)
        assert {:error, :invalid_hex} = Digest.decode(malformed)
      end
    end

    test "rejects unsupported or uppercase algorithm prefixes as :unknown_algorithm" do
      for unknown <- [
            "md5:d41d8cd98f00b204e9800998ecf8427e",
            "sha1:aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
            "SHA256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
          ] do
        refute Digest.valid?(unknown)
        assert {:error, :unknown_algorithm} = Digest.decode(unknown)
      end
    end

    test "rejects unprefixed, leading-colon, empty, and non-binary terms as :invalid_format" do
      for bad_format <- ["nocolon", ":ba7816bf", "", nil, :sha256, 12_345] do
        refute Digest.valid?(bad_format)
        assert {:error, :invalid_format} = Digest.decode(bad_format)
      end
    end
  end

  describe "equal?/2 and matches?/2" do
    test "compares matching and differing canonical digests in constant time" do
      abc_256 = Digest.compute("abc", :sha256)
      xyz_256 = Digest.compute("xyz", :sha256)
      abc_384 = Digest.compute("abc", :sha384)

      assert Digest.equal?(abc_256, abc_256)
      refute Digest.equal?(abc_256, xyz_256)
      refute Digest.equal?(abc_256, abc_384)
      refute Digest.equal?(abc_256, nil)
      refute Digest.equal?(nil, nil)
      refute Digest.equal?("malformed", "malformed")
    end

    test "verifies raw binary payloads against sha256, sha384, and sha512 pins" do
      for alg <- [:sha256, :sha384, :sha512] do
        pin = Digest.compute("certificate-spki-der", alg)
        assert Digest.matches?("certificate-spki-der", pin)
        refute Digest.matches?("tampered-spki-der", pin)
      end

      refute Digest.matches?("certificate-spki-der", "sha256:bad")
      refute Digest.matches?("certificate-spki-der", nil)
    end
  end
end
