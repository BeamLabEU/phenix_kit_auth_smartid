defmodule PhoenixKitAuthSmartID.EncryptedString do
  @moduledoc """
  An Ecto type for a string kept encrypted in its column
  (`PhoenixKit.Integrations.Encryption`, AES-256-GCM, `enc:v1:` prefix).

  `Encryption.encrypt_value/1` writes plain text when no key is in use, which is
  the wrong failure for a session secret. This type therefore refuses to dump
  a plain value unless the key is a working one (`:dedicated` or
  `:legacy_secret_key_base`) and the result really is ciphertext, so a value can
  never reach the database as plain text through a schema that uses it.

  Callers encrypt first with `encrypt/1`, which answers `:error` without a key,
  and put the ciphertext into the struct; `dump/1` passes ciphertext through.
  The refusal in `dump/1` is only the backstop for a caller that did not, and it
  raises an error that does not contain the value (Ecto's own message for a
  value its type rejects prints the value, and this one is a secret).

  Loading a value that cannot be decrypted (the key changed under a live
  attempt) gives `nil` instead of raising: the attempt then fails its checks
  like any other broken attempt. A value without the prefix is not accepted as
  plain text either; it loads as `nil`.
  """

  use Ecto.Type

  alias PhoenixKit.Integrations.Encryption

  @working_tiers [:dedicated, :legacy_secret_key_base]

  @doc "Whether a working encryption key is in use right now."
  @spec key_ready?() :: boolean()
  def key_ready?, do: Encryption.status() in @working_tiers

  @doc "The ciphertext of `value`, or `:error` when no working key is in use."
  @spec encrypt(String.t()) :: {:ok, String.t()} | :error
  def encrypt(value) when is_binary(value) do
    if key_ready?() do
      ciphertext = Encryption.encrypt_value(value)

      if Encryption.encrypted?(ciphertext) and ciphertext != value,
        do: {:ok, ciphertext},
        else: :error
    else
      :error
    end
  end

  @impl Ecto.Type
  def type, do: :string

  @impl Ecto.Type
  def cast(value) when is_binary(value) or is_nil(value), do: {:ok, value}
  def cast(_other), do: :error

  @impl Ecto.Type
  def dump(nil), do: {:ok, nil}

  def dump(value) when is_binary(value) do
    if Encryption.encrypted?(value) do
      {:ok, value}
    else
      case encrypt(value) do
        {:ok, ciphertext} ->
          {:ok, ciphertext}

        :error ->
          raise ArgumentError,
                "PhoenixKitAuthSmartID.EncryptedString: no working encryption key, " <>
                  "refusing to store a secret (value not shown)"
      end
    end
  end

  def dump(_other), do: :error

  @impl Ecto.Type
  def load(nil), do: {:ok, nil}

  def load(stored) when is_binary(stored) do
    with true <- Encryption.encrypted?(stored),
         {:ok, plain} when is_binary(plain) <- Encryption.decrypt_value(stored) do
      {:ok, plain}
    else
      _ -> {:ok, nil}
    end
  end

  def load(_other), do: :error
end
