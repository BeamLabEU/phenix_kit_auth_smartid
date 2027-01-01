defmodule PhoenixKitAuthSmartID.Client.SessionStatus do
  @moduledoc """
  The answer of `GET /v3/session/{id}`.

  `response` is the decoded JSON object exactly as received (string keys): the
  input of `PhoenixKitAuthSmartID.Verifier.verify/4`. It holds the signature, the
  certificate and the document number, so it never shows up in `inspect/1`.

    * `state` - `"RUNNING"` or `"COMPLETE"` (any other value is kept as is)
    * `end_result` - `result.endResult` when the session is complete, else `nil`
  """

  @derive {Inspect, except: [:response]}
  @enforce_keys [:state, :end_result, :response]
  defstruct @enforce_keys

  @type t :: %__MODULE__{
          state: String.t(),
          end_result: String.t() | nil,
          response: map()
        }
end
