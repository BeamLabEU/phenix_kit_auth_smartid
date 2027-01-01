defmodule PhoenixKitAuthSmartID.TrustTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Trust

  @priv Path.expand("../../priv", __DIR__)

  defp fingerprint(der), do: :sha256 |> :crypto.hash(der) |> Base.encode16(case: :lower)

  defp subject_cn(der) do
    {:rdnSequence, rdns} = :public_key.pkix_decode_cert(der, :otp) |> elem(1) |> elem(6)

    for [{:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, cn}}] <- rdns, do: cn
  end

  defp self_issued?(der), do: :public_key.pkix_is_self_signed(der)

  describe "demo set" do
    test "loads two roots and two issuing CAs with the committed fingerprints" do
      assert {:ok, %{anchors: anchors, issuers: issuers}} = Trust.get(:demo)
      fp = Trust.fingerprints(:demo)

      assert Enum.map(anchors, &fingerprint/1) == fp.anchors
      assert Enum.map(issuers, &fingerprint/1) == fp.issuers
      assert length(anchors) == 2 and length(issuers) == 2
    end

    test "anchors are the self-signed TEST roots, issuers are the 2024 EID-Q CAs under them" do
      {:ok, %{anchors: anchors, issuers: issuers}} = Trust.get(:demo)

      assert Enum.all?(anchors, &self_issued?/1)
      refute Enum.any?(issuers, &self_issued?/1)

      assert anchors |> Enum.flat_map(&subject_cn/1) |> Enum.sort() ==
               ["TEST of SK ID Solutions ROOT G1E", "TEST of SK ID Solutions ROOT G1R"]

      assert issuers |> Enum.flat_map(&subject_cn/1) |> Enum.sort() ==
               ["TEST of SK ID Solutions EID-Q 2024E", "TEST of SK ID Solutions EID-Q 2024R"]

      for issuer <- issuers do
        assert Enum.count(anchors, &:public_key.pkix_is_issuer(issuer, &1)) == 1
      end
    end
  end

  describe "prod set" do
    test "loads three roots and three issuing CAs with the committed fingerprints" do
      assert {:ok, %{anchors: anchors, issuers: issuers}} = Trust.get(:prod)
      fp = Trust.fingerprints(:prod)

      assert Enum.map(anchors, &fingerprint/1) == fp.anchors
      assert Enum.map(issuers, &fingerprint/1) == fp.issuers
      assert length(anchors) == 3 and length(issuers) == 3
    end

    # the three CAs that SK's certificate profile (4.8, 2.1) names for qualified Smart-ID
    test "anchors are the self-signed production roots, issuers are the 2024 EID-Q CAs and EID-SK 2016 under them" do
      {:ok, %{anchors: anchors, issuers: issuers}} = Trust.get(:prod)

      assert Enum.all?(anchors, &self_issued?/1)

      assert anchors |> Enum.flat_map(&subject_cn/1) |> Enum.sort() ==
               [
                 "EE Certification Centre Root CA",
                 "SK ID Solutions ROOT G1E",
                 "SK ID Solutions ROOT G1R"
               ]

      assert issuers |> Enum.flat_map(&subject_cn/1) |> Enum.sort() ==
               ["EID-SK 2016", "SK ID Solutions EID-Q 2024E", "SK ID Solutions EID-Q 2024R"]

      for issuer <- issuers do
        assert Enum.count(anchors, &:public_key.pkix_is_issuer(issuer, &1)) == 1
      end
    end
  end

  describe "demo and prod stay apart" do
    test "no demo certificate is part of the prod set and the other way round" do
      {:ok, demo} = Trust.get(:demo)
      {:ok, prod} = Trust.get(:prod)

      assert MapSet.disjoint?(
               MapSet.new(demo.anchors ++ demo.issuers),
               MapSet.new(prod.anchors ++ prod.issuers)
             )

      demo_fp = Trust.fingerprints(:demo)
      prod_fp = Trust.fingerprints(:prod)

      assert MapSet.disjoint?(
               MapSet.new(demo_fp.anchors ++ demo_fp.issuers),
               MapSet.new(prod_fp.anchors ++ prod_fp.issuers)
             )
    end

    test "no demo certificate chains into the prod anchors" do
      {:ok, demo} = Trust.get(:demo)
      {:ok, prod} = Trust.get(:prod)

      for issuer <- demo.issuers, anchor <- prod.anchors do
        refute :public_key.pkix_is_issuer(issuer, anchor)
      end
    end

    test "only :demo and :prod exist" do
      assert Enum.sort(Trust.environments()) == [:demo, :prod]
      assert {:error, :unknown_environment} = Trust.get(:staging)
      assert {:error, :unknown_environment} = Trust.get("prod")
      assert {:error, :unknown_environment} = Trust.get(nil)
      assert Trust.fingerprints(:staging) == nil
    end
  end

  describe "the fingerprint check bites" do
    @describetag :tmp_dir

    setup %{tmp_dir: dir} do
      File.cp_r!(@priv, dir)
      %{dir: dir}
    end

    test "an untouched copy loads", %{dir: dir} do
      assert {:ok, _} = Trust.get(:prod, priv_dir: dir)
      assert {:ok, _} = Trust.get(:demo, priv_dir: dir)
    end

    test "a demo root dropped over a prod root is refused", %{dir: dir} do
      File.cp!(
        Path.join(dir, "certs/demo/test_root_g1e.pem"),
        Path.join(dir, "certs/prod/root_g1e.pem")
      )

      assert {:error, {:trust_file, "root_g1e.pem", :fingerprint_mismatch}} =
               Trust.get(:prod, priv_dir: dir)
    end

    test "a different certificate under the right name is refused", %{dir: dir} do
      File.cp!(
        Path.join(dir, "certs/prod/eid_q_2024r.pem"),
        Path.join(dir, "certs/prod/eid_q_2024e.pem")
      )

      assert {:error, {:trust_file, "eid_q_2024e.pem", :fingerprint_mismatch}} =
               Trust.get(:prod, priv_dir: dir)
    end

    test "a file with a flipped byte is refused", %{dir: dir} do
      path = Path.join(dir, "certs/demo/test_root_g1r.pem")
      [{:Certificate, der, _}] = path |> File.read!() |> :public_key.pem_decode()
      <<head::binary-size(100), byte, tail::binary>> = der
      flipped = <<head::binary, Bitwise.bxor(byte, 1), tail::binary>>
      File.write!(path, :public_key.pem_encode([{:Certificate, flipped, :not_encrypted}]))

      assert {:error, {:trust_file, "test_root_g1r.pem", :fingerprint_mismatch}} =
               Trust.get(:demo, priv_dir: dir)
    end

    test "a bundle, garbage and a missing file are refused", %{dir: dir} do
      bundle = Path.join(dir, "certs/prod/root_g1e.pem")

      File.write!(
        bundle,
        File.read!(bundle) <> File.read!(Path.join(dir, "certs/prod/root_g1r.pem"))
      )

      assert {:error, {:trust_file, "root_g1e.pem", :not_exactly_one_certificate}} =
               Trust.get(:prod, priv_dir: dir)

      File.write!(bundle, "not a certificate")

      assert {:error, {:trust_file, "root_g1e.pem", :not_exactly_one_certificate}} =
               Trust.get(:prod, priv_dir: dir)

      File.rm!(bundle)
      assert {:error, {:trust_file, "root_g1e.pem", :enoent}} = Trust.get(:prod, priv_dir: dir)
    end

    test "damage in the prod directory does not affect the demo set", %{dir: dir} do
      File.rm!(Path.join(dir, "certs/prod/root_g1e.pem"))
      assert {:ok, _} = Trust.get(:demo, priv_dir: dir)
    end
  end

  describe "Trust.tls_pins/2" do
    test "each environment loads its own fingerprint-checked certificate" do
      assert {:ok, [demo]} = Trust.tls_pins(:demo)
      assert {:ok, [prod]} = Trust.tls_pins(:prod)

      assert fingerprint(demo) ==
               "5f832330caf640f3ec066531113c0c786c62c1f2ac3820499b629a1f330cf065"

      assert fingerprint(prod) ==
               "594e4fe717dbb30fb94889c13e765f0c43dd97b41f3f2cce5a4b8e798e7dc8f9"
    end

    test "a swapped file is refused" do
      dir = Path.join(System.tmp_dir!(), "pins_#{System.unique_integer([:positive])}")
      File.mkdir_p!(Path.join(dir, "certs/tls/demo"))
      on_exit(fn -> File.rm_rf!(dir) end)

      # the prod pin under the demo file name: right file, wrong fingerprint
      src =
        Application.app_dir(
          :phoenix_kit_auth_smartid,
          "priv/certs/tls/prod/rp_api_smart_id_com_2026.pem"
        )

      File.cp!(src, Path.join(dir, "certs/tls/demo/sid_demo_sk_ee_2026.pem"))

      assert {:error, {:trust_file, "sid_demo_sk_ee_2026.pem", :fingerprint_mismatch}} =
               Trust.tls_pins(:demo, priv_dir: dir)

      assert {:error, {:trust_file, _, :enoent}} = Trust.tls_pins(:prod, priv_dir: dir)
    end

    test "an unknown environment has no pins" do
      assert {:error, :unknown_environment} = Trust.tls_pins(:staging)
      assert {:error, :unknown_environment} = Trust.tls_pins("demo")
    end
  end

  describe "tls_pin_status/2 and pin_warning/3" do
    @describetag :tmp_dir

    test "report the bundled pins with the file, the committed fingerprint and the expiry" do
      assert {:ok, [pin]} = Trust.tls_pin_status(:demo)
      assert pin.file == "sid_demo_sk_ee_2026.pem"

      [{:Certificate, der, _}] =
        [@priv, "certs", "tls", "demo", pin.file]
        |> Path.join()
        |> File.read!()
        |> :public_key.pem_decode()

      assert pin.fingerprint == fingerprint(der)
      assert pin.not_after == ~U[2027-03-21 23:59:59Z]

      assert {:ok, [prod]} = Trust.tls_pin_status(:prod)
      assert prod.not_after == ~U[2027-03-21 23:59:59Z]
    end

    test "an unknown environment is an error, not a crash" do
      assert {:error, :unknown_environment} = Trust.tls_pin_status(:staging)
      assert {:error, :unknown_environment} = Trust.tls_pin_status("demo")
    end

    test "a file that is missing or altered is an error naming the file", %{tmp_dir: dir} do
      assert {:error, {:trust_file, "sid_demo_sk_ee_2026.pem", :enoent}} =
               Trust.tls_pin_status(:demo, priv_dir: dir)

      File.mkdir_p!(Path.join([dir, "certs", "tls", "demo"]))

      File.cp!(
        Path.join([@priv, "certs", "tls", "prod", "rp_api_smart_id_com_2026.pem"]),
        Path.join([dir, "certs", "tls", "demo", "sid_demo_sk_ee_2026.pem"])
      )

      assert {:error, {:trust_file, "sid_demo_sk_ee_2026.pem", _}} =
               Trust.tls_pin_status(:demo, priv_dir: dir)
    end

    test "the warning is about the newest pin, and starts 30 days before it lapses" do
      pins = fn at -> [%{file: "a.pem", fingerprint: "x", not_after: at}] end
      expires = ~U[2027-03-21 23:59:59Z]

      assert :ok = Trust.pin_warning(pins.(expires), ~U[2027-02-01 00:00:00Z])
      assert {:expiring, 30} = Trust.pin_warning(pins.(expires), ~U[2027-02-19 23:59:59Z])
      assert {:expiring, 1} = Trust.pin_warning(pins.(expires), ~U[2027-03-20 12:00:00Z])
      assert :expired = Trust.pin_warning(pins.(expires), ~U[2027-03-22 00:00:00Z])
      assert :expired = Trust.pin_warning(pins.(expires), expires)
    end

    test "an older pin that is about to lapse is no reason to warn while a newer one is bundled" do
      old = %{file: "old.pem", fingerprint: "x", not_after: ~U[2027-03-01 00:00:00Z]}
      new = %{file: "new.pem", fingerprint: "y", not_after: ~U[2028-03-01 00:00:00Z]}
      now = ~U[2027-02-20 00:00:00Z]

      assert :ok = Trust.pin_warning([old, new], now)
      assert {:expiring, 9} = Trust.pin_warning([old], now)
      assert :expired = Trust.pin_warning([], now)
    end
  end

  describe "the Mobile-ID sets" do
    @mid [method: :mobile_id]

    test "each environment loads two roots and three issuing CAs with the committed fingerprints" do
      for env <- [:demo, :prod] do
        assert {:ok, set} = Trust.get(env, @mid)
        assert length(set.anchors) == 2
        assert length(set.issuers) == 3

        committed = Trust.fingerprints(env, @mid)
        assert Enum.map(set.anchors, &fingerprint/1) == committed.anchors
        assert Enum.map(set.issuers, &fingerprint/1) == committed.issuers

        assert Enum.all?(set.anchors, &self_issued?/1)
        refute Enum.any?(set.issuers, &self_issued?/1)
      end
    end

    test "every issuing CA is issued by exactly one of the roots of its set" do
      for env <- [:demo, :prod] do
        {:ok, set} = Trust.get(env, @mid)

        for issuer <- set.issuers do
          assert [_one] = Enum.filter(set.anchors, &:public_key.pkix_is_issuer(issuer, &1))
        end
      end
    end

    test "the issuers are the ones SK lists for Mobile-ID" do
      {:ok, demo} = Trust.get(:demo, @mid)
      {:ok, prod} = Trust.get(:prod, @mid)

      assert demo.issuers |> Enum.flat_map(&subject_cn/1) |> Enum.sort() ==
               [
                 "TEST of ESTEID-SK 2015",
                 "TEST of EID-SK 2016",
                 "TEST of SK ID Solutions EID-Q 2021E"
               ]
               |> Enum.sort()

      assert prod.issuers |> Enum.flat_map(&subject_cn/1) |> Enum.sort() ==
               ["ESTEID-SK 2015", "EID-SK 2016", "SK ID Solutions EID-Q 2021E"] |> Enum.sort()
    end

    test "demo and prod stay apart, and no demo certificate chains into a prod root" do
      {:ok, demo} = Trust.get(:demo, @mid)
      {:ok, prod} = Trust.get(:prod, @mid)

      assert MapSet.disjoint?(
               MapSet.new(demo.anchors ++ demo.issuers),
               MapSet.new(prod.anchors ++ prod.issuers)
             )

      for issuer <- demo.issuers, anchor <- prod.anchors do
        refute :public_key.pkix_is_issuer(issuer, anchor)
      end

      for issuer <- prod.issuers, anchor <- demo.anchors do
        refute :public_key.pkix_is_issuer(issuer, anchor)
      end
    end

    test "the two demo sets share ROOT G1E and no issuing CA" do
      {:ok, mid} = Trust.get(:demo, @mid)
      {:ok, sid} = Trust.get(:demo)

      assert MapSet.disjoint?(MapSet.new(mid.issuers), MapSet.new(sid.issuers))
      assert shared_names(mid.anchors, sid.anchors) == ["TEST of SK ID Solutions ROOT G1E"]
    end

    # EID-SK 2016 issued for both methods: there the policies of the certificate
    # (`check_profile/1`, `check_mobile_id_profile/1`) tell them apart, not the chain.
    test "the two production sets share EID-SK 2016 and its root, and ROOT G1E" do
      {:ok, mid} = Trust.get(:prod, @mid)
      {:ok, sid} = Trust.get(:prod)

      assert shared_names(mid.issuers, sid.issuers) == ["EID-SK 2016"]

      assert shared_names(mid.anchors, sid.anchors) ==
               ["EE Certification Centre Root CA", "SK ID Solutions ROOT G1E"]
    end

    defp shared_names(ders, others) do
      ders
      |> Enum.filter(&(&1 in others))
      |> Enum.flat_map(&subject_cn/1)
      |> Enum.sort()
    end

    test "the TLS pins are the host certificates of the Mobile-ID hosts" do
      assert {:ok, [demo]} = Trust.tls_pins(:demo, @mid)
      assert {:ok, [prod]} = Trust.tls_pins(:prod, @mid)

      assert fingerprint(demo) ==
               "3f11a49be6cb6f74ae217281acec7bbef6345c3bd15ac9d8a300e3c6c6f17845"

      assert fingerprint(prod) ==
               "b30b591c193f8bb05666d4832ea3257bac04e0d23d727e64105ad725897cb0c8"

      assert {:ok, [_]} = Trust.tls_pin_status(:demo, @mid)
      assert {:ok, [_]} = Trust.tls_pin_status(:prod, @mid)
    end

    test "an unknown method has no set" do
      assert {:error, :unknown_environment} = Trust.get(:demo, method: :other)
      assert {:error, :unknown_environment} = Trust.tls_pins(:demo, method: :other)
      assert Trust.fingerprints(:demo, method: :other) == nil
    end

    @tag :tmp_dir
    test "the fingerprint check bites, and damage in one method does not touch the other", %{
      tmp_dir: dir
    } do
      File.cp_r!(@priv, dir)
      assert {:ok, _} = Trust.get(:prod, [priv_dir: dir] ++ @mid)

      # a demo root dropped over a prod root
      File.cp!(
        Path.join(dir, "certs/mobile_id/demo/test_ee_root.pem"),
        Path.join(dir, "certs/mobile_id/prod/ee_root.pem")
      )

      assert {:error, {:trust_file, "ee_root.pem", :fingerprint_mismatch}} =
               Trust.get(:prod, [priv_dir: dir] ++ @mid)

      # a Smart-ID pin under the Mobile-ID pin's name
      File.cp!(
        Path.join(dir, "certs/tls/demo/sid_demo_sk_ee_2026.pem"),
        Path.join(dir, "certs/tls/mobile_id/demo/tsp_demo_sk_ee_2026.pem")
      )

      assert {:error, {:trust_file, "tsp_demo_sk_ee_2026.pem", :fingerprint_mismatch}} =
               Trust.tls_pins(:demo, [priv_dir: dir] ++ @mid)

      assert {:ok, _} = Trust.get(:prod, priv_dir: dir)
      assert {:ok, [_]} = Trust.tls_pins(:demo, priv_dir: dir)
    end
  end
end
