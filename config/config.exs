import Config

# Test seams of this package (a verifier `:trust` set, a client `:base_url` and
# `:cacerts`) are compiled in only for this repository's own test run. A
# dependency's config files are not loaded by the host application, so a host
# gets the secure default unless it sets the flag itself.
if config_env() == :test do
  config :phoenix_kit_auth_smartid, allow_test_overrides: true
  import_config "test.exs"
end
