defmodule PhoenixKitAuthSmartID.Verifier.Signature do
  @moduledoc """
  The `signature` object of an ACSP_V2 authentication response: parameter
  allowlist and verification over the payload rebuilt from OUR stored data.

  Only this exact family is accepted: `rsassa-pss`, MGF1 with the same hash as
  the message hash, salt length equal to the hash length, trailer field
  `0xbc`, hash one of SHA-256, SHA-384, SHA-512. The values the response claims
  are never fed into the verification unless they passed the allowlist.

  The signed payload is

      scheme | ACSP_V2 | serverRandom | rpChallenge | userChallenge |
      B64(rpName) | B64(brokeredRpName) | B64(SHA-256(interactions)) |
      interactionTypeUsed | callback | flowType

  with `rpChallenge`, `interactions`, the RP name and the callback taken from
  the stored attempt, never from the response. `callback` is empty for every
  flow except Web2App and App2App.
  """

  alias PhoenixKitAuthSmartID.Verifier.Expectation

  @hashes %{
    "SHA-256" => {:sha256, 32},
    "SHA-384" => {:sha384, 48},
    "SHA-512" => {:sha512, 64}
  }

  @type hash :: :sha256 | :sha384 | :sha512

  @doc """
  Checks the algorithm parameters against the allowlist and returns the hash
  and the salt length to verify with.
  """
  @spec check_parameters(map()) ::
          {:ok, hash(), pos_integer()}
          | {:error,
             :signature_algorithm_not_allowed
             | :hash_not_allowed
             | :mgf_not_allowed
             | :salt_length_not_allowed
             | :trailer_not_allowed
             | :malformed_response}
  def check_parameters(%{
        "signatureAlgorithm" => algorithm,
        "signatureAlgorithmParameters" => params
      }) do
    with :ok <- check_algorithm(algorithm),
         {:ok, hash_name, hash, hash_length} <- check_hash(params),
         :ok <- check_mgf(params, hash_name),
         :ok <- check_salt(params, hash_length),
         :ok <- check_trailer(params) do
      {:ok, hash, hash_length}
    end
  end

  def check_parameters(_), do: {:error, :malformed_response}

  defp check_algorithm("rsassa-pss"), do: :ok
  defp check_algorithm(_), do: {:error, :signature_algorithm_not_allowed}

  defp check_hash(%{"hashAlgorithm" => name}) when is_binary(name) do
    case @hashes do
      %{^name => {hash, length}} -> {:ok, name, hash, length}
      _ -> {:error, :hash_not_allowed}
    end
  end

  defp check_hash(_), do: {:error, :hash_not_allowed}

  defp check_mgf(
         %{
           "maskGenAlgorithm" => %{
             "algorithm" => "id-mgf1",
             "parameters" => %{"hashAlgorithm" => hash_name}
           }
         },
         hash_name
       ),
       do: :ok

  defp check_mgf(_, _), do: {:error, :mgf_not_allowed}

  defp check_salt(%{"saltLength" => length}, length) when is_integer(length), do: :ok
  defp check_salt(_, _), do: {:error, :salt_length_not_allowed}

  defp check_trailer(%{"trailerField" => "0xbc"}), do: :ok
  defp check_trailer(_), do: {:error, :trailer_not_allowed}

  @doc """
  The exact string that was signed.
  """
  @spec payload(map(), String.t(), Expectation.t(), String.t()) ::
          {:ok, String.t()} | {:error, :callback_missing}
  def payload(response, scheme, %Expectation{} = expected, interaction_type_used) do
    %{
      "signature" => %{
        "serverRandom" => server_random,
        "userChallenge" => user_challenge,
        "flowType" => flow
      }
    } =
      response

    with {:ok, callback} <- callback_field(flow, expected) do
      {:ok,
       Enum.join(
         [
           scheme,
           "ACSP_V2",
           server_random,
           expected.rp_challenge,
           user_challenge,
           Base.encode64(expected.rp_name),
           Base.encode64(expected.brokered_rp_name),
           Base.encode64(:crypto.hash(:sha256, expected.interactions)),
           interaction_type_used,
           callback,
           flow
         ],
         "|"
       )}
    end
  end

  defp callback_field(flow, %Expectation{callback_url: url})
       when flow in ["Web2App", "App2App"] do
    if is_binary(url) and url != "", do: {:ok, url}, else: {:error, :callback_missing}
  end

  defp callback_field(_flow, _expected), do: {:ok, ""}

  @doc """
  Verifies the signature value over the rebuilt payload with the certificate's
  RSA key. `scheme` is the scheme name of the environment.
  """
  @spec verify(map(), Expectation.t(), String.t(), tuple()) ::
          :ok
          | {:error,
             :signature_invalid
             | :callback_missing
             | :malformed_response
             | :signature_algorithm_not_allowed
             | :hash_not_allowed
             | :mgf_not_allowed
             | :salt_length_not_allowed
             | :trailer_not_allowed}
  def verify(%{"signature" => signature} = response, %Expectation{} = expected, scheme, rsa_key) do
    with {:ok, hash, salt_length} <- check_parameters(signature),
         {:ok, value} <- decode_value(signature),
         {:ok, interaction_type_used} <- interaction_type_used(response),
         {:ok, message} <- payload(response, scheme, expected, interaction_type_used) do
      valid? =
        :public_key.verify(message, hash, value, rsa_key,
          rsa_padding: :rsa_pkcs1_pss_padding,
          rsa_pss_saltlen: salt_length,
          rsa_mgf1_md: hash
        )

      if valid?, do: :ok, else: {:error, :signature_invalid}
    end
  rescue
    _ -> {:error, :signature_invalid}
  end

  def verify(_, _, _, _), do: {:error, :malformed_response}

  defp decode_value(%{"value" => value}) when is_binary(value) do
    case Base.decode64(value) do
      {:ok, bytes} when byte_size(bytes) > 0 -> {:ok, bytes}
      _ -> {:error, :malformed_response}
    end
  end

  defp decode_value(_), do: {:error, :malformed_response}

  defp interaction_type_used(%{"interactionTypeUsed" => used})
       when is_binary(used) and used != "",
       do: {:ok, used}

  defp interaction_type_used(_), do: {:error, :malformed_response}
end
