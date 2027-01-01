defmodule PhoenixKitAuthSmartID.DeviceLinkTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.DeviceLink
  alias PhoenixKitAuthSmartID.DeviceLink.Params
  alias PhoenixKitAuthSmartID.Fixtures

  # Inputs and expected values of the "authCode calculation" page of the SK
  # Smart-ID RP API v3 documentation (examples 1 and 7: authentication sessions,
  # Web2App and QR). The documentation uses a brokered RP name.
  @doc_secret "B98ODiVCebRedSwdTk51zFSaGYyHtY1H2A0ocAi3/Ps="
  @doc_rp_challenge "GYS+yoah6emAcVDNIajwSs6UB/M95XrDxMzXBUkwQJ9YFDipXXzGpPc7raWcuc2+TEoRc7WvIZ/7dU/iRXenYg=="
  @doc_interactions "W3sidHlwZSI6ImNvbmZpcm1hdGlvbk1lc3NhZ2UiLCJkaXNwbGF5VGV4dDIwMCI6IkxvbmdlciBkZXNjcmlwdGlvbiBvZiB0aGUgdHJhbnNhY3Rpb24gY29udGV4dCJ9LHsidHlwZSI6ImRpc3BsYXlUZXh0QW5kUElOIiwiZGlzcGxheVRleHQ2MCI6IlNob3J0IGRlc2NyaXB0aW9uIG9mIHRoZSB0cmFuc2FjdGlvbiBjb250ZXh0In1d"
  @doc_callback "https://rp.example.com/callback-url?value=RrKjjT4aggzu27YBddX1bQ"
  @doc_qr_auth_code "OY1eHaD4UYedrBwtqUbSkpa0w7ttm4FllPkCD_3wlE0"
  @doc_web2app_auth_code "aegUh6gCKkXBJhhvtJqSTWB5_2W8TDQt5eZ7db6krv0"

  defp doc_params(type, overrides \\ []) do
    base = %Params{
      type: type,
      environment: :prod,
      device_link_base: "https://smart-id.com/device-link",
      session_token: "wGIrqveE6AuGDATZKmR1mtAZ",
      session_secret: @doc_secret,
      rp_challenge: @doc_rp_challenge,
      rp_name: "DEMO",
      brokered_rp_name: "Example RP",
      interactions: @doc_interactions,
      callback_url: if(type == :web2app, do: @doc_callback),
      elapsed_seconds: if(type == :qr, do: 22)
    }

    struct!(base, overrides)
  end

  describe "documented test vectors" do
    test "QR authentication: example 7" do
      assert {:ok, @doc_qr_auth_code} = DeviceLink.auth_code(doc_params(:qr))

      assert {:ok, link} = DeviceLink.build(doc_params(:qr))

      assert link ==
               "https://smart-id.com/device-link?deviceLinkType=QR&elapsedSeconds=22" <>
                 "&sessionToken=wGIrqveE6AuGDATZKmR1mtAZ&sessionType=auth&version=1.0&lang=eng" <>
                 "&authCode=" <> @doc_qr_auth_code
    end

    test "Web2App authentication: example 1" do
      assert {:ok, @doc_web2app_auth_code} = DeviceLink.auth_code(doc_params(:web2app))

      assert {:ok, link} = DeviceLink.build(doc_params(:web2app))

      assert link ==
               "https://smart-id.com/device-link?deviceLinkType=Web2App" <>
                 "&sessionToken=wGIrqveE6AuGDATZKmR1mtAZ&sessionType=auth&version=1.0&lang=eng" <>
                 "&authCode=" <> @doc_web2app_auth_code
    end
  end

  describe "payload layout" do
    test "QR: callback field is empty but the separator stays; elapsedSeconds is in the link" do
      payload = DeviceLink.auth_code_payload(doc_params(:qr))
      fields = String.split(payload, "|")

      assert length(fields) == 8
      assert Enum.at(fields, 0) == "smart-id"
      assert Enum.at(fields, 1) == "ACSP_V2"
      assert Enum.at(fields, 2) == @doc_rp_challenge
      assert Enum.at(fields, 3) == Base.encode64("DEMO")
      assert Enum.at(fields, 4) == Base.encode64("Example RP")
      assert Enum.at(fields, 5) == @doc_interactions
      assert Enum.at(fields, 6) == ""
      assert Enum.at(fields, 7) =~ "deviceLinkType=QR&elapsedSeconds=22&"
    end

    test "Web2App: callback field holds the URL; no elapsedSeconds anywhere" do
      payload = DeviceLink.auth_code_payload(doc_params(:web2app))
      fields = String.split(payload, "|")

      assert Enum.at(fields, 6) == @doc_callback
      refute payload =~ "elapsedSeconds"
    end

    test "the broker field is empty by default" do
      payload = DeviceLink.auth_code_payload(doc_params(:qr, brokered_rp_name: ""))
      assert payload |> String.split("|") |> Enum.at(4) == ""
    end

    test "scheme name per environment" do
      assert DeviceLink.scheme_name(:demo) == "smart-id-demo"
      assert DeviceLink.scheme_name(:prod) == "smart-id"

      assert doc_params(:qr, environment: :demo)
             |> DeviceLink.auth_code_payload()
             |> String.starts_with?("smart-id-demo|ACSP_V2|")

      assert doc_params(:qr)
             |> DeviceLink.auth_code_payload()
             |> String.starts_with?("smart-id|ACSP_V2|")
    end

    test "query parameters are not URL-encoded" do
      params = doc_params(:qr, session_token: "a+b/c=d e&f", lang: "e n")
      assert DeviceLink.unprotected_link(params) =~ "sessionToken=a+b/c=d e&f&sessionType=auth"
      assert DeviceLink.unprotected_link(params) =~ "&lang=e n"
    end
  end

  describe "the lang of a link follows the language of the page" do
    test "the UI languages of the module map to SK's ISO 639-2 codes, anything else to eng" do
      for {locale, lang} <- [
            {"et", "est"},
            {"lv", "lav"},
            {"lt", "lit"},
            {"ru", "rus"},
            {"de", "deu"},
            {"fr", "fra"},
            {"en", "eng"},
            {"ET", "est"},
            {"de-AT", "deu"},
            {"fr_CA", "fra"},
            {"en-GB", "eng"},
            {"xx", "eng"},
            {"", "eng"},
            {nil, "eng"},
            {:et, "eng"}
          ] do
        assert DeviceLink.lang(locale) == lang, "locale #{inspect(locale)}"
      end
    end

    test "nothing of a locale but a code from the fixed list reaches a link" do
      for hostile <- ["et&x=1", "ru|", "e n", "\"><script>", "<et>"] do
        assert DeviceLink.lang(hostile) == "eng"
      end
    end
  end

  describe "every input changes the authCode" do
    setup do
      {:ok, base} = DeviceLink.auth_code(doc_params(:qr))
      %{base: base}
    end

    test "QR inputs", %{base: base} do
      mutations = [
        elapsed_seconds: 23,
        session_token: "wGIrqveE6AuGDATZKmR1mtAA",
        rp_name: "DEMO2",
        brokered_rp_name: "Other RP",
        rp_challenge: String.replace(@doc_rp_challenge, "GYS", "GYT"),
        interactions: String.replace(@doc_interactions, "W3si", "W3sj"),
        session_secret: Base.encode64("another secret"),
        environment: :demo,
        lang: "est",
        device_link_base: "https://smart-id.com/other"
      ]

      for {field, value} <- mutations do
        assert {:ok, changed} = DeviceLink.auth_code(doc_params(:qr, [{field, value}]))
        refute changed == base, "changing #{field} did not change the authCode"
      end
    end

    test "Web2App callback" do
      {:ok, base} = DeviceLink.auth_code(doc_params(:web2app))

      {:ok, changed} =
        DeviceLink.auth_code(doc_params(:web2app, callback_url: @doc_callback <> "x"))

      refute changed == base
    end
  end

  describe "validation" do
    test "QR needs elapsedSeconds and no callback" do
      assert {:error, :elapsed_seconds_required} =
               DeviceLink.build(doc_params(:qr, elapsed_seconds: nil))

      assert {:error, :elapsed_seconds_required} =
               DeviceLink.build(doc_params(:qr, elapsed_seconds: -1))

      assert {:error, :callback_not_allowed_for_qr} =
               DeviceLink.build(doc_params(:qr, callback_url: @doc_callback))
    end

    test "Web2App needs a callback and no elapsedSeconds" do
      assert {:error, :callback_required} =
               DeviceLink.build(doc_params(:web2app, callback_url: nil))

      assert {:error, :callback_required} =
               DeviceLink.build(doc_params(:web2app, callback_url: ""))

      assert {:error, :elapsed_seconds_not_allowed_for_web2app} =
               DeviceLink.build(doc_params(:web2app, elapsed_seconds: 3))
    end

    test "bad session secret, environment and empty fields" do
      assert {:error, :bad_session_secret} =
               DeviceLink.build(doc_params(:qr, session_secret: "not base64!"))

      assert {:error, :bad_session_secret} = DeviceLink.build(doc_params(:qr, session_secret: ""))

      assert {:error, :unknown_environment} =
               DeviceLink.build(doc_params(:qr, environment: :test))

      assert {:error, :rp_name_required} = DeviceLink.build(doc_params(:qr, rp_name: ""))

      assert {:error, :interactions_required} =
               DeviceLink.build(doc_params(:qr, interactions: ""))

      assert {:error, :session_token_required} =
               DeviceLink.build(doc_params(:qr, session_token: ""))

      assert {:error, :unknown_link_type} =
               DeviceLink.build(doc_params(:qr, type: :carrier_pigeon))
    end

    test "params do not leak secrets through inspect" do
      shown = inspect(doc_params(:qr))
      refute shown =~ @doc_secret
      refute shown =~ @doc_rp_challenge
      refute shown =~ "wGIrqveE6AuGDATZKmR1mtAZ"
    end
  end

  describe "recorded demo flows" do
    # Regression tests: the stored link was made by this same DeviceLink code
    # when the flow was recorded, so rebuilding it shows the code has not
    # changed, not that SK accepts it (it is not established that the mock
    # service validates the authCode). Correctness against SK comes from the
    # documented authCode vectors above.
    for name <- Fixtures.names() do
      test "#{name}: the accepted link is reproduced exactly" do
        fixture = Fixtures.load(unquote(name))

        assert {:ok, link} = DeviceLink.build(fixture.link_params)
        assert link == fixture.link["accepted_link"]
        assert link =~ "&authCode="
      end

      test "#{name}: a different scheme name would not reproduce it" do
        fixture = Fixtures.load(unquote(name))
        {:ok, prod_code} = DeviceLink.auth_code(%{fixture.link_params | environment: :prod})

        refute String.ends_with?(fixture.link["accepted_link"], prod_code)
      end
    end
  end
end
