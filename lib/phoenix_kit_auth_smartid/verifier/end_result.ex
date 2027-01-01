defmodule PhoenixKitAuthSmartID.Verifier.EndResult do
  @moduledoc """
  The category of a session that SK ended with anything but `OK`.

  The documented results only (of the session status of the Smart-ID RP API v3 and of MID),
  each as an atom of this module. Any other value is `:end_result_not_ok`: what SK sends is
  never made into an atom and never logged.
  """

  @smart_id %{
    "USER_REFUSED" => :user_refused,
    "USER_REFUSED_INTERACTION" => :user_refused_interaction,
    "USER_REFUSED_CERT_CHOICE" => :user_refused_cert_choice,
    "TIMEOUT" => :session_timeout,
    "DOCUMENT_UNUSABLE" => :document_unusable,
    "ACCOUNT_UNUSABLE" => :account_unusable,
    "WRONG_VC" => :wrong_vc,
    "REQUIRED_INTERACTION_NOT_SUPPORTED_BY_APP" => :required_interaction_not_supported,
    "PROTOCOL_FAILURE" => :protocol_failure,
    "EXPECTED_LINKED_SESSION" => :expected_linked_session,
    "SERVER_ERROR" => :sk_server_error
  }

  @mobile_id %{
    "TIMEOUT" => :session_timeout,
    "NOT_MID_CLIENT" => :not_mid_client,
    "USER_CANCELLED" => :user_cancelled,
    "SIGNATURE_HASH_MISMATCH" => :signature_hash_mismatch,
    "PHONE_ABSENT" => :phone_absent,
    "DELIVERY_ERROR" => :delivery_error,
    "SIM_ERROR" => :sim_error
  }

  @doc "The category of `result`, which may be anything SK put there."
  @spec category(:smart_id | :mobile_id, term()) :: atom()
  def category(method, result), do: method |> documented() |> Map.get(result, :end_result_not_ok)

  @doc false
  @spec documented(:smart_id | :mobile_id) :: %{String.t() => atom()}
  def documented(:smart_id), do: @smart_id
  def documented(:mobile_id), do: @mobile_id
end
