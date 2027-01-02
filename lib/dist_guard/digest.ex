defmodule DistGuard.Digest do
  @moduledoc """
  Functions for computing, encoding, decoding, and comparing prefixed
  cryptographic digests.

  Formats raw binary payloads (such as distribution cookies, DER-encoded X.509
  certificates or SPKI structures, and Noise protocol public or pre-shared keys)
  into canonical `"<algorithm>:<lowercase-hex>"` strings suitable for policy
  pinning and redacted audit diagnostics.
  """
  @moduledoc since: "0.1.0"

  @supported_algorithms [:sha256, :sha384, :sha512]

  @typedoc """
  Supported OTP `:crypto` SHA-2 hash algorithm identifier.
  """
  @type algorithm :: :sha256 | :sha384 | :sha512

  @typedoc """
  Canonical lowercase hex-encoded digest string prefixed with `"<algorithm>:"`.
  """
  @type t :: String.t()

  @typedoc """
  Validation failure reason returned by `decode/1`.
  """
  @type decode_error :: :invalid_format | :invalid_hex | :unknown_algorithm

  @doc """
  Computes a canonical `"sha256:<hex>"` digest for `data`.

  ## Examples

      iex> DistGuard.Digest.sha256("abc")
      "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  """
  @doc since: "0.1.0"
  @spec sha256(data :: binary()) :: t()
  def sha256(data) when is_binary(data) do
    compute(data, :sha256)
  end

  @doc """
  Computes a canonical `"<algorithm>:<hex>"` digest for `data`.

  Supports `:sha256` (default), `:sha384`, and `:sha512`.

  ## Examples

      iex> DistGuard.Digest.compute("abc", :sha256)
      "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

      iex> digest = DistGuard.Digest.compute("abc", :sha384)
      iex> String.starts_with?(digest, "sha384:") and byte_size(digest) == 103
      true

  """
  @doc since: "0.1.0"
  @spec compute(data :: binary(), algorithm :: algorithm()) :: t()
  def compute(data, algorithm \\ :sha256)
      when is_binary(data) and algorithm in @supported_algorithms do
    raw = :crypto.hash(algorithm, data)
    encode(raw, algorithm)
  end

  @doc """
  Encodes a pre-computed raw digest binary as `"<algorithm>:<lowercase-hex>"`.

  Raises `FunctionClauseError` if `raw_digest` does not match the exact byte
  size of `algorithm` (32 bytes for `:sha256`, 48 for `:sha384`, 64 for `:sha512`).

  ## Examples

      iex> raw = :crypto.hash(:sha256, "abc")
      iex> DistGuard.Digest.encode(raw, :sha256)
      "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  """
  @doc since: "0.1.0"
  @spec encode(
          raw_digest :: <<_::256>> | <<_::384>> | <<_::512>>,
          algorithm :: algorithm()
        ) :: t()
  def encode(<<raw::binary-size(32)>>, :sha256) do
    "sha256:" <> :binary.encode_hex(raw, :lowercase)
  end

  def encode(<<raw::binary-size(48)>>, :sha384) do
    "sha384:" <> :binary.encode_hex(raw, :lowercase)
  end

  def encode(<<raw::binary-size(64)>>, :sha512) do
    "sha512:" <> :binary.encode_hex(raw, :lowercase)
  end

  @doc """
  Decodes and validates a canonical `"<algorithm>:<lowercase-hex>"` digest string.

  Returns `{:ok, {algorithm, raw_digest_bytes}}` when `digest` uses a supported
  algorithm prefix and exact-length lowercase hexadecimal encoding, or
  `{:error, reason}` otherwise. Uppercase hexadecimal characters and legacy
  algorithms (such as MD5 or SHA-1) are rejected to preserve a single canonical
  representation across policy pins and audit reports.

  ## Examples

      iex> {:ok, {:sha256, raw}} =
      ...>   DistGuard.Digest.decode(
      ...>     "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
      ...>   )
      iex> byte_size(raw)
      32

      iex> DistGuard.Digest.decode("sha1:aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
      {:error, :unknown_algorithm}

      iex> DistGuard.Digest.decode("sha256:not_valid_hex")
      {:error, :invalid_hex}

  """
  @doc since: "0.1.0"
  @spec decode(digest :: term()) :: {:ok, {algorithm(), binary()}} | {:error, decode_error()}
  def decode(digest) when is_binary(digest), do: decode_binary(digest)
  def decode(_other), do: {:error, :invalid_format}

  @doc """
  Returns `true` if `digest` is a valid canonical digest string, otherwise `false`.

  ## Examples

      iex> DistGuard.Digest.valid?(DistGuard.Digest.sha256("abc"))
      true

      iex> DistGuard.Digest.valid?("sha256:UPPERCASE")
      false

  """
  @doc since: "0.1.0"
  @spec valid?(digest :: term()) :: boolean()
  def valid?(digest) do
    match?({:ok, _}, decode(digest))
  end

  @doc """
  Compares two canonical digest strings in constant time.

  Returns `true` only when both `left` and `right` decode as valid canonical
  digests of the same algorithm whose raw byte buffers match under
  `:crypto.hash_equals/2`.

  ## Examples

      iex> digest = DistGuard.Digest.sha256("abc")
      iex> DistGuard.Digest.equal?(digest, digest)
      true

      iex> DistGuard.Digest.equal?("invalid", "invalid")
      false

  """
  @doc since: "0.1.0"
  @spec equal?(left :: term(), right :: term()) :: boolean()
  def equal?(left, right) do
    case {decode(left), decode(right)} do
      {{:ok, {algorithm, left_raw}}, {:ok, {algorithm, right_raw}}} ->
        :crypto.hash_equals(left_raw, right_raw)

      _other ->
        false
    end
  end

  @doc """
  Verifies `data` against `expected_digest` in constant time.

  Extracts the hash algorithm from `expected_digest`, hashes `data` directly to
  raw bytes without intermediate hex encoding, and compares the raw digests via
  `:crypto.hash_equals/2`. Returns `false` if `expected_digest` is malformed.

  ## Examples

      iex> pin = DistGuard.Digest.compute("spki-der-payload", :sha384)
      iex> DistGuard.Digest.matches?("spki-der-payload", pin)
      true
      iex> DistGuard.Digest.matches?("other-payload", pin)
      false

  """
  @doc since: "0.1.0"
  @spec matches?(data :: binary(), expected_digest :: term()) :: boolean()
  def matches?(data, expected_digest) when is_binary(data) do
    case decode(expected_digest) do
      {:ok, {algorithm, expected_raw}} ->
        actual_raw = :crypto.hash(algorithm, data)
        :crypto.hash_equals(actual_raw, expected_raw)

      {:error, _reason} ->
        false
    end
  end

  ## Helpers

  defp decode_binary(<<"sha256:", hex::binary-size(64)>>), do: decode_lowercase_hex(:sha256, hex)
  defp decode_binary(<<"sha384:", hex::binary-size(96)>>), do: decode_lowercase_hex(:sha384, hex)
  defp decode_binary(<<"sha512:", hex::binary-size(128)>>), do: decode_lowercase_hex(:sha512, hex)
  defp decode_binary(<<"sha256:", _rest::binary>>), do: {:error, :invalid_hex}
  defp decode_binary(<<"sha384:", _rest::binary>>), do: {:error, :invalid_hex}
  defp decode_binary(<<"sha512:", _rest::binary>>), do: {:error, :invalid_hex}
  defp decode_binary(<<?:, _rest::binary>>), do: {:error, :invalid_format}
  defp decode_binary(<<_first, rest::binary>>), do: classify_unrecognized(rest)
  defp decode_binary(<<>>), do: {:error, :invalid_format}

  defp classify_unrecognized(<<?:, _rest::binary>>), do: {:error, :unknown_algorithm}
  defp classify_unrecognized(<<_byte, rest::binary>>), do: classify_unrecognized(rest)
  defp classify_unrecognized(<<>>), do: {:error, :invalid_format}

  defp decode_lowercase_hex(algorithm, hex) do
    if lowercase_hex?(hex) do
      {:ok, {algorithm, :binary.decode_hex(hex)}}
    else
      {:error, :invalid_hex}
    end
  end

  defp lowercase_hex?(<<byte, rest::binary>>) when byte in ?0..?9 or byte in ?a..?f do
    lowercase_hex?(rest)
  end

  defp lowercase_hex?(<<>>), do: true
  defp lowercase_hex?(<<_invalid, _rest::binary>>), do: false
end
