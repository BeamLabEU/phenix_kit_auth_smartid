defmodule PhoenixKitAuthSmartID.Web.ReasonTest do
  # The table of every category of the module and what a person is told of it. The table is
  # written out here, apart from the module's own, and the sources are searched for
  # categories: one that has no row fails.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import Phoenix.LiveViewTest, only: [rendered_to_string: 1]

  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Verifier.EndResult
  alias PhoenixKitAuthSmartID.Web.Reason

  @lib Path.expand("../../../lib/phoenix_kit_auth_smartid", __DIR__)

  setup do
    :ok = Settings.set_environment(:demo)
  end

  # {category, what Smart-ID says, what Mobile-ID says}
  @told [
    {:user_refused, :cancelled, :phone},
    {:user_refused_interaction, :cancelled, :phone},
    {:user_refused_cert_choice, :cancelled, :phone},
    {:session_timeout, :timed_out, :phone},
    {:expired, :timed_out, :phone},
    {:already_signed_in, :signed_in, :signed_in},
    {:document_unusable, :account_unusable, :phone},
    {:account_unusable, :account_unusable, :phone},
    # the certificate is the same the next time
    {:certificate_level_not_qualified, :account_unusable, :phone},
    {:certificate_expired, :account_unusable, :phone},
    {:extended_key_usage_mismatch, :account_unusable, :phone},
    {:key_usage_mismatch, :account_unusable, :phone},
    {:policy_mismatch, :account_unusable, :phone},
    {:leaf_is_ca, :account_unusable, :phone},
    {:unsupported_key_type, :account_unusable, :phone},
    {:identity_type_not_allowed, :account_unusable, :phone},
    {:country_mismatch, :account_unusable, :phone},
    {:bad_identity, :account_unusable, :phone},
    {:bad_subject, :account_unusable, :phone},
    {:ocsp_no_responder, :account_unusable, :phone},
    {:country_not_allowed, :country, :phone},
    {:ocsp_revoked, :revoked, :phone},
    {:ocsp_not_issued, :revoked, :phone},
    {:crl_revoked, :revoked, :phone},
    {:ocsp_unknown, :not_confirmed, :phone},
    # the site, the visitor's address
    {:closed, :closed, :closed},
    {:method_closed, :closed, :closed},
    {:disabled, :closed, :closed},
    {:rate_limited, :closed, :closed},
    {:ip_day_limit, :closed, :closed},
    {:daily_cap_reached, :closed, :closed},
    {:prod_not_available, :closed, :closed},
    {:rp_uuid_missing, :closed, :closed},
    {:rp_name_missing, :closed, :closed},
    {:identity_key_missing, :closed, :closed},
    {:encryption_unavailable, :closed, :closed},
    {:untrusted_host, :closed, :closed},
    {:display_text, :closed, :closed},
    {:invalid_config, :closed, :closed},
    {:invalid_extra_pins, :closed, :closed},
    {:pins_unavailable, :closed, :closed},
    {:pins_expired, :closed, :closed},
    {:trust_unavailable, :closed, :closed},
    {:no_country, :closed, :closed},
    {:unauthorized, :closed, :closed},
    {:forbidden, :closed, :closed},
    {:client_too_old, :closed, :closed},
    {:settings_unreadable, :unavailable, :unavailable},
    {:environment_unavailable, :unavailable, :unavailable},
    # no answer of SK
    {:transport, :unavailable, :unavailable},
    {:maintenance, :unavailable, :unavailable},
    # an answer of SK, or something that is asked only after one: Mobile-ID keeps silent
    {:server_error, :unavailable, :phone},
    {:ocsp_unreachable, :unavailable, :phone},
    {:ocsp_not_successful, :unavailable, :phone},
    {:crl_unreachable, :unavailable, :phone},
    {:untrusted_chain, :closed, :phone},
    {:issuer_expired, :closed, :phone},
    {:ocsp_critical_extension, :closed, :phone},
    {:crl_no_anchor, :closed, :phone},
    {:crl_no_distribution_point, :closed, :phone},
    {:crl_unsupported, :closed, :phone},
    # what was typed
    {:invalid_input, :failed, :check_input},
    # known before anything is typed: the person's own session or browser
    {:other_method_pending, :still_open, :still_open},
    {:no_binding, :not_started, :not_started}
  ]

  # "Did not work" for Smart-ID, the common text for Mobile-ID.
  @did_not_work ~w(
    end_result_not_ok wrong_vc required_interaction_not_supported protocol_failure
    expected_linked_session sk_server_error
    not_mid_client user_cancelled signature_hash_mismatch phone_absent delivery_error sim_error
    phone_limit code_limit
    bad_request not_found unexpected_response invalid_params poll_crashed
    raised busy unexpected result_not_stored attempt_not_stored no_attempt abandoned
    attempt_unreadable binding_mismatch binding_required callback_mismatch environment_mismatch
    method_mismatch not_a_link not_pending not_verified return_to_too_long unknown_attempt
    unknown_callback unknown_token user_required wrong_account wrong_method
    confirmation_expired environment_changed no_result not_a_login unknown_identity
    registration_closed
    not_allowed impersonated stale_session privileged_in_demo unconfirmed
    linked_to_other_user already_linked
    session_not_complete malformed_response bad_signature_protocol bad_signature
    signature_algorithm_mismatch signature_algorithm_not_allowed signature_invalid
    hash_algorithm_mismatch hash_not_allowed mgf_not_allowed salt_length_not_allowed
    trailer_not_allowed callback_missing session_secret_digest_mismatch user_challenge_mismatch
    flow_type_not_offered interaction_not_offered identity_mismatch
    bad_certificate certificate_not_yet_valid path_validation_crashed
    bad_clock bad_trust bad_revocation
    bad_input bad_key unknown_environment
    ocsp_bad_certificate ocsp_bad_responder ocsp_bad_signature ocsp_cert_id_mismatch
    ocsp_malformed ocsp_nonce_mismatch ocsp_not_yet_valid ocsp_stale
    crl_bad_signature crl_malformed crl_not_yet_valid crl_older crl_stale
  )a

  @table @told ++ for(category <- @did_not_work, do: {category, :failed, :phone})

  # Files whose errors never reach these pages: the settings page, the e-mail step (it has
  # pages of its own), jobs and mails, and links that are not drawn when they cannot be made.
  @elsewhere ~w(admin.ex readiness.ex expiry.ex registrations.ex sign_up.ex mail_task.ex
    device_link.ex encrypted_string.ex web/settings_live.ex web/status.ex
    web/status_card.ex web/register_controller.ex)

  # Refusals of a value that the settings page saves, and of a parser whose caller names the
  # category.
  @never ~w(invalid invalid_cap invalid_country invalid_days invalid_environment invalid_host
    invalid_rp_name invalid_rp_uuid sign_in_off)a

  defp categories(path) do
    path |> File.read!() |> Code.string_to_quoted!() |> in_ast()
  end

  defp in_ast(ast) do
    {_ast, found} =
      Macro.prewalk(ast, [], fn
        # {:error, :category}, in a tuple or in a type
        {:error, category} = node, found when is_atom(category) ->
          {node, [category | found]}

        # the arguments that become one: fail(state, :expired), refused(conn, :wrong_method)
        # (`fail/3` of the profile page takes a reason, not a category)
        {name, _meta, arguments} = node, found
        when is_list(arguments) and
               (name in [:or_category, :refused] or (name == :fail and length(arguments) < 3)) ->
          {node, Enum.filter(arguments, &category?/1) ++ found}

        # Respond.failed(conn, :raised)
        {{:., _, [_module, :failed]}, _meta, arguments} = node, found ->
          {node, Enum.filter(arguments, &category?/1) ++ found}

        # failed(conn, attempt, :no_result, source); the pages' own `failed/2` takes a reason
        {:failed, _meta, arguments} = node, found
        when is_list(arguments) and length(arguments) > 2 ->
          {node, Enum.filter(arguments, &category?/1) ++ found}

        # defp error_for_status(400), do: :bad_request
        {:defp, _meta, [head, [do: category]]} = node, found when is_atom(category) ->
          case head do
            {:when, _, [{:error_for_status, _, _} | _]} -> {node, [category | found]}
            {:error_for_status, _, _} -> {node, [category | found]}
            _ -> {node, found}
          end

        node, found ->
          {node, found}
      end)

    found |> Enum.filter(&category?/1) |> Enum.uniq()
  end

  defp category?(value), do: is_atom(value) and value not in [nil, true, false, :error]

  defp of_the_sources do
    for path <- Path.wildcard(Path.join(@lib, "**/*.ex")),
        Path.relative_to(path, @lib) not in @elsewhere,
        category <- categories(path),
        category not in @never,
        uniq: true,
        do: category
  end

  test "every category of the module has a row" do
    rows = for {category, _smart_id, _mobile_id} <- @table, do: category
    assert of_the_sources() -- rows == []
    assert rows == Enum.uniq(rows)

    for method <- [:smart_id, :mobile_id],
        {_result, category} <- EndResult.documented(method),
        do: assert(category in rows)
  end

  test "the search finds the categories it is for" do
    assert in_ast(
             quote do
               {:error, :one}
               fail(state, :two)
               text |> or_category(:three)
               refused(conn, :six, environment: :demo)
               Respond.failed(conn, :seven)
               conn |> Respond.failed(:eight, method: :mobile_id)
               failed(conn, attempt, :nine, source)
               failed(socket, :a_reason)
               defp error_for_status(400), do: :four
               defp error_for_status(status) when status > 4, do: :five
             end
           )
           |> Enum.sort() == [:eight, :five, :four, :nine, :one, :seven, :six, :three, :two]
  end

  for environment <- [:demo, :prod] do
    test "every category gives its reason in #{environment}" do
      for {category, smart_id, mobile_id} <- @table do
        smart_id =
          if category == :ocsp_not_issued and unquote(environment) == :demo,
            do: :not_issued,
            else: smart_id

        told = fn method, category -> Reason.of(method, category, unquote(environment)) end

        assert {category, smart_id, mobile_id} ==
                 {category, told.(:smart_id, category), told.(:mobile_id, category)}

        # the same of a poll that failed for it
        assert told.(:smart_id, {:poll_failed, category}) == smart_id
        assert told.(:mobile_id, {:poll_failed, category}) == mobile_id
      end
    end
  end

  # The callback names its reason to the profile, which knows no other than these.
  test "every reason that a category gives is one of `all/0`" do
    given = for {_category, smart_id, mobile_id} <- @table, do: [smart_id, mobile_id]
    assert Enum.uniq(List.flatten([:not_issued | given])) -- Reason.all() == []
  end

  test "the demo is explained where the attempt and the site are in the demo" do
    assert Reason.of(:smart_id, :ocsp_not_issued, :demo) == :not_issued
    assert Reason.of(:smart_id, :ocsp_not_issued, :prod) == :revoked
    assert Reason.of(:smart_id, :ocsp_not_issued) == :revoked

    settings_unreadable()
    assert Reason.of(:smart_id, :ocsp_not_issued, :demo) == :revoked
    settings_readable()

    {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
    assert Reason.of(:smart_id, :ocsp_not_issued, :demo) == :revoked
  end

  test "what is not a category is the quiet reason" do
    for odd <- [nil, "USER_REFUSED", {:raised, "RuntimeError"}, %{a: 1}, :never_heard_of] do
      assert Reason.of(:smart_id, odd, :demo) == :failed
      assert Reason.of(:mobile_id, odd, :demo) == :phone
    end
  end

  defp body(reason, method, place) do
    assigns = %{id: "x", reason: reason, method: method, place: place, __changed__: nil}
    assigns |> Reason.notice() |> rendered_to_string()
  end

  describe "Mobile-ID" do
    test "the body is one for every answer of SK and for the limits of the number and the code" do
      site = ~w(closed method_closed disabled rate_limited ip_day_limit daily_cap_reached
        prod_not_available rp_uuid_missing rp_name_missing identity_key_missing
        encryption_unavailable untrusted_host display_text invalid_config invalid_extra_pins
        pins_unavailable pins_expired trust_unavailable no_country settings_unreadable
        environment_unavailable transport maintenance
        unauthorized forbidden client_too_old already_signed_in invalid_input
        other_method_pending no_binding)a

      for environment <- [:demo, :prod], place <- [:sign_in, :elsewhere] do
        bodies =
          for {category, _, _} <- @table, category not in site, uniq: true do
            :mobile_id |> Reason.of(category, environment) |> body(:mobile_id, place)
          end

        assert [_one] = bodies
      end
    end

    test "says nothing about being a client" do
      for reason <- [:phone, :check_input, :unavailable, :closed, :still_open, :not_started],
          place <- [:sign_in, :elsewhere] do
        refute body(reason, :mobile_id, place) =~ ~r/client|contract|not a Mobile-ID|user/i
      end
    end

    test "a cap that is reached hides which limit was asked first" do
      for category <- [:phone_limit, :code_limit, :daily_cap_reached, :invalid_input] do
        assert :mobile_id |> Reason.of(category) |> Reason.under_cap(true) == :closed
      end
    end
  end

  describe "under a cap that is reached" do
    test "no reason invites to try again" do
      for {category, _, _} <- @table, method <- [:smart_id, :mobile_id] do
        refute method |> Reason.of(category, :demo) |> Reason.under_cap(true) |> Reason.retry?()
      end
    end

    test "one that did not invite to it stays" do
      for reason <- ~w(revoked account_unusable country closed still_open not_started signed_in)a do
        assert Reason.under_cap(reason, true) == reason
      end

      assert Reason.under_cap(:cancelled, false) == :cancelled
    end
  end

  describe "the demo's explanation" do
    test "links to SK's demo, in a new tab" do
      links = :not_issued |> body(:smart_id, :sign_in) |> LazyHTML.from_fragment()
      links = LazyHTML.query(links, "a[target=_blank][rel='noopener noreferrer']")

      assert LazyHTML.attribute(links, "href") == [
               "https://sid.demo.sk.ee/portal/login",
               "https://demo.sk.ee/upload_cert/"
             ]
    end

    test "is on no page of production, for any category and method" do
      for {category, _, _} <- @table,
          method <- [:smart_id, :mobile_id],
          place <- [:sign_in, :elsewhere] do
        refute method |> Reason.of(category, :prod) |> body(method, place) =~ "demo"
      end
    end
  end

  test "no sentence for a visitor names SK by its short name alone" do
    texts =
      for reason <- Reason.all(),
          method <- [:smart_id, :mobile_id],
          place <- [:sign_in, :elsewhere],
          uniq: true,
          do: Reason.text(reason, method, place)

    assert Enum.any?(texts, &(&1 =~ "SK ID Solutions"))
    assert Enum.filter(texts, &(&1 =~ ~r/\bSK\b(?! ID Solutions)/)) == []

    assert Reason.text(:account_unusable, :smart_id, :sign_in) =~ "Your Smart-ID account"
  end
end
