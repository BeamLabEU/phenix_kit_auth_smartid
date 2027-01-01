defmodule PhoenixKitAuthSmartID.Verifier.MobileIdSignature do
  @moduledoc """
  The signature check of a Mobile-ID authentication.

  The phone signs the hash the RP sent, as a pre-hashed value (nothing is
  hashed again here):

    * ECDSA: the signature is `r || s`, each half as long as the curve's
      coordinate; it is converted to DER and verified over the stored digest;
    * RSA: PKCS#1 v1.5 over the stored digest (with the `DigestInfo` of the
      hash type), as long as the modulus.

  `algorithm` is the string of the response (`SHA256WithECEncryption`,
  `SHA512WithRSAEncryption`, ...). It must be the one the stored hash type and
  the key type of the certificate give; anything else is refused before a
  signature is looked at.
  """

  @min_rsa_bytes 256

  @spec verify(
          signature :: String.t(),
          algorithm :: String.t(),
          digest :: binary(),
          hash_type :: :sha256 | :sha384 | :sha512,
          key :: {:rsa, tuple()} | {:ec, binary(), tuple(), pos_integer()}
        ) ::
          :ok | {:error, :signature_algorithm_mismatch | :bad_signature | :malformed_response}
  def verify(signature, algorithm, digest, hash_type, key)
      when is_binary(signature) and is_binary(algorithm) and is_binary(digest) do
    with :ok <- check_algorithm(algorithm, hash_type, key),
         {:ok, raw} <- decode(signature) do
      check(raw, digest, hash_type, key)
    end
  end

  def verify(_signature, _algorithm, _digest, _hash_type, _key), do: {:error, :malformed_response}

  defp check_algorithm(algorithm, hash_type, key) do
    expected = "SHA" <> hash_bits(hash_type) <> "With" <> key_name(key) <> "Encryption"
    if algorithm == expected, do: :ok, else: {:error, :signature_algorithm_mismatch}
  end

  defp hash_bits(:sha256), do: "256"
  defp hash_bits(:sha384), do: "384"
  defp hash_bits(:sha512), do: "512"

  defp key_name({:rsa, _}), do: "RSA"
  defp key_name({:ec, _, _, _}), do: "EC"

  defp decode(signature) do
    case Base.decode64(signature) do
      {:ok, raw} when byte_size(raw) > 0 -> {:ok, raw}
      _ -> {:error, :malformed_response}
    end
  end

  defp check(raw, digest, hash_type, {:ec, point, params, size}) do
    case raw do
      <<r::binary-size(size), s::binary-size(size)>> ->
        der =
          :public_key.der_encode(
            :"ECDSA-Sig-Value",
            {:"ECDSA-Sig-Value", :binary.decode_unsigned(r), :binary.decode_unsigned(s)}
          )

        verified(
          :public_key.verify({:digest, digest}, hash_type, der, {{:ECPoint, point}, params})
        )

      _ ->
        {:error, :bad_signature}
    end
  end

  defp check(raw, digest, hash_type, {:rsa, {:RSAPublicKey, modulus, _exponent} = key}) do
    size = modulus |> :binary.encode_unsigned() |> byte_size()

    if size >= @min_rsa_bytes and byte_size(raw) == size,
      do: verified(:public_key.verify({:digest, digest}, hash_type, raw, key)),
      else: {:error, :bad_signature}
  end

  defp verified(true), do: :ok
  defp verified(false), do: {:error, :bad_signature}
end
