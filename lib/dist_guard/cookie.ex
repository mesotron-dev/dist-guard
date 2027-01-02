defmodule DistGuard.Cookie do
  @moduledoc """
  Functions for generating, validating, resolving, and fingerprinting BEAM
  distribution cookies.

  Enforces printable-ASCII constraints compatible with `vm.args`, `erlexec`,
  quoted POSIX shell variables, and the ERTS 255-character atom limit without
  interning unvalidated binaries into the BEAM atom table.
  """
  @moduledoc since: "0.1.0"

  alias DistGuard.Digest
  alias DistGuard.Error

  @min_byte_size 32
  @max_byte_size 255
  @min_distinct_bytes 8
  @forbidden_bytes [?", ?', ?\\, ?$, ?`, ?#]

  @typedoc """
  Normalized UTF-8 distribution cookie string.
  """
  @type t :: String.t()

  @typedoc """
  Validation failure reason returned by `validate/1`.

  Raw input terms are omitted from `:invalid_type` so non-binary secret
  material (such as Erlang charlists) does not leak into logs or exceptions.
  """
  @type validation_error ::
          :invalid_type
          | :low_diversity
          | :missing
          | :unsafe_characters
          | {:exceeds_atom_limit, pos_integer()}
          | {:too_short, non_neg_integer()}

  defguardp is_unset_atom(value) when value in [nil, false, true, :nocookie]
  defguardp is_unset(value) when is_unset_atom(value) or value == ""
  defguardp is_safe_byte(byte) when byte in 0x21..0x7E and byte not in @forbidden_bytes

  @doc """
  Generates a 256-bit cryptographically random Base64URL cookie string.

  Returns an unpadded 43-character printable-ASCII string suitable for
  `releases/COOKIE`, `RELEASE_COOKIE`, `vm.args`, and BEAM distribution atoms.

  ## Examples

      iex> cookie = DistGuard.Cookie.generate()
      iex> byte_size(cookie)
      43
      iex> DistGuard.Cookie.valid?(cookie)
      true

  """
  @doc since: "0.1.0"
  @spec generate() :: t()
  def generate do
    bytes = :crypto.strong_rand_bytes(@min_byte_size)
    Base.url_encode64(bytes, padding: false)
  end

  @doc """
  Returns `true` if `cookie` satisfies all length, character, and diversity
  constraints, otherwise `false`.

  ## Examples

      iex> DistGuard.Cookie.valid?("0123456789abcdef0123456789abcdef")
      true

      iex> DistGuard.Cookie.valid?(:nocookie)
      false

  """
  @doc since: "0.1.0"
  @spec valid?(cookie :: term()) :: boolean()
  def valid?(cookie) do
    validate(cookie) == :ok
  end

  @doc """
  Validates a distribution cookie atom or string against length, character, and
  byte-diversity constraints.

  Requires 32 to 255 printable-ASCII bytes (`0x21..0x7E`), excluding whitespace,
  control characters, `vm.args` comment delimiters (`#`), and `erlexec` or
  quoted POSIX shell escape/expansion characters (`"`, `'`, `\\`, `$`, `` ` ``),
  with at least 8 distinct byte values.

  Cookies containing unquoted shell metacharacters (such as `;`, `|`, or `&`)
  remain unsafe if interpolated unquoted into `sh -c` commands; pass cookies
  through `releases/COOKIE` or double-quoted `"$RELEASE_COOKIE"` environment
  bindings.

  ## Examples

      iex> DistGuard.Cookie.validate("0123456789abcdef0123456789abcdef")
      :ok

      iex> DistGuard.Cookie.validate(:nocookie)
      {:error, :missing}

      iex> DistGuard.Cookie.validate("too_short")
      {:error, {:too_short, 9}}

  """
  @doc since: "0.1.0"
  @spec validate(cookie :: term()) :: :ok | {:error, validation_error()}
  def validate(unset) when is_unset(unset), do: {:error, :missing}
  def validate(cookie) when is_atom(cookie), do: validate_binary(Atom.to_string(cookie))
  def validate(cookie) when is_binary(cookie), do: validate_binary(cookie)
  def validate(_other), do: {:error, :invalid_type}

  @doc """
  Validates `cookie` as in `validate/1`, raising `DistGuard.Error` on failure.

  ## Examples

      iex> DistGuard.Cookie.validate!("0123456789abcdef0123456789abcdef")
      :ok

  """
  @doc since: "0.1.0"
  @spec validate!(cookie :: term()) :: :ok
  def validate!(cookie) do
    case validate(cookie) do
      :ok -> :ok
      {:error, reason} -> raise Error, reason: :invalid_cookie, details: reason
    end
  end

  @doc """
  Resolves the effective cookie string from a live node cookie atom and an
  optional `RELEASE_COOKIE` environment string.

  Prefers an active `node_cookie` (any atom other than `:nocookie`, `nil`, or a
  boolean) over `env_cookie`, converting the existing atom via `Atom.to_string/1`
  without interning `env_cookie` into the BEAM atom table. Returns `nil` when
  neither source supplies a cookie.

  ## Examples

      iex> DistGuard.Cookie.resolve(:prod_node_cookie, "fallback_env_cookie")
      "prod_node_cookie"

      iex> DistGuard.Cookie.resolve(:nocookie, "fallback_env_cookie")
      "fallback_env_cookie"

      iex> DistGuard.Cookie.resolve(:nocookie, nil)
      nil

  """
  @doc since: "0.1.0"
  @spec resolve(node_cookie :: atom(), env_cookie :: String.t() | nil) :: t() | nil
  def resolve(node_cookie, env_cookie)
      when is_atom(node_cookie) and not is_unset_atom(node_cookie) and
             (is_binary(env_cookie) or is_nil(env_cookie)) do
    Atom.to_string(node_cookie)
  end

  def resolve(node_cookie, env_cookie)
      when is_unset_atom(node_cookie) and is_binary(env_cookie) and env_cookie != "" do
    env_cookie
  end

  def resolve(node_cookie, env_cookie)
      when is_unset_atom(node_cookie) and (env_cookie == "" or is_nil(env_cookie)) do
    nil
  end

  @doc """
  Computes a `"sha256:<hex>"` digest for an active cookie atom or string, or
  `nil` when unset.

  Does not enforce `validate/1` constraints so `DistGuard.Audit` can fingerprint
  weak live cookies during posture inspections without exposing raw credentials.

  ## Examples

      iex> DistGuard.Cookie.fingerprint(:abc)
      "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

      iex> DistGuard.Cookie.fingerprint(:abc) == DistGuard.Cookie.fingerprint("abc")
      true

      iex> DistGuard.Cookie.fingerprint(:nocookie)
      nil

  """
  @doc since: "0.1.0"
  @spec fingerprint(cookie :: atom() | t()) :: Digest.t() | nil
  def fingerprint(unset) when is_unset(unset), do: nil
  def fingerprint(cookie) when is_atom(cookie), do: Digest.sha256(Atom.to_string(cookie))
  def fingerprint(cookie) when is_binary(cookie), do: Digest.sha256(cookie)

  ## Helpers

  defp validate_binary(bin) do
    size = byte_size(bin)

    cond do
      size < @min_byte_size -> {:error, {:too_short, size}}
      size > @max_byte_size -> {:error, {:exceeds_atom_limit, size}}
      true -> scan_bytes(bin, %{})
    end
  end

  defp scan_bytes(<<byte, rest::binary>>, seen) when is_safe_byte(byte) do
    scan_bytes(rest, record_byte(seen, byte))
  end

  defp scan_bytes(<<>>, seen) when map_size(seen) >= @min_distinct_bytes, do: :ok
  defp scan_bytes(<<>>, _seen), do: {:error, :low_diversity}
  defp scan_bytes(<<_unsafe, _rest::binary>>, _seen), do: {:error, :unsafe_characters}

  defp record_byte(seen, byte)
       when map_size(seen) < @min_distinct_bytes and not is_map_key(seen, byte) do
    Map.put(seen, byte, true)
  end

  defp record_byte(seen, _byte), do: seen
end
