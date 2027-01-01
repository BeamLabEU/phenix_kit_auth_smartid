defmodule PhoenixKitAuthSmartID.IdentityHash do
  @moduledoc """
  The stored key of an identity.

  `"v1:" <> hex(HMAC-SHA256(key, "<environment>|<canonical>"))`, lowercase hex.
  The environment is part of the input, so a demo identity never collides with
  a production one, and the key is a dedicated secret passed in by the caller.
  The personal code is not stored anywhere in plain text; only this hash is.
  """

  alias PhoenixKitAuthSmartID.Identity

  @min_key_bytes 32

  @doc """
  Hashes a verified identity. The key must be a binary of at least 32 bytes.
  """
  @spec compute(Identity.t(), binary()) :: {:ok, String.t()} | {:error, :bad_key}
  def compute(identity, key) when is_struct(identity, Identity) do
    compute(identity.environment, identity.canonical, key)
  end

  @doc false
  # Hashes any canonical string; kept for tests. Production code hashes a
  # verified identity through `compute/2`.
  @spec compute(:demo | :prod, String.t(), binary()) ::
          {:ok, String.t()} | {:error, :bad_key | :bad_input}
  def compute(env, canonical, key) when env in [:demo, :prod] and is_binary(canonical) do
    if is_binary(key) and byte_size(key) >= @min_key_bytes do
      mac = :crypto.mac(:hmac, :sha256, key, "#{env}|#{canonical}")
      {:ok, "v1:" <> Base.encode16(mac, case: :lower)}
    else
      {:error, :bad_key}
    end
  end

  def compute(_env, _canonical, _key), do: {:error, :bad_input}
end
