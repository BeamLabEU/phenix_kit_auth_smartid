defmodule PhoenixKitAuthSmartID.Migrations do
  @moduledoc """
  The versioned migrations of this package's own tables.

  They follow the decentralized protocol core's `mix phoenix_kit.update` discovers
  through `c:PhoenixKit.Module.migration_module/0`: `current_version/0`,
  `migrated_version_runtime/1`, an idempotent `up/1` and a version-aware
  `down/1`. The shape follows `phoenix_kit_legal` and `phoenix_kit_billing`:
  the SQL is plain data (`up_statements/1`, `down_statements/2`), so a test can
  run exactly what a host runs.

  The migrated version is a `auth_smartid_schema:<N>` comment on
  `phoenix_kit_auth_smartid_identities`.

  ## Version 1

    * `phoenix_kit_auth_smartid_identities` - one row per linked identity. The
      unique `identity_hash` is what enforces "one identity, one account". The
      personal code and the document number are NOT stored, only their keyed
      hash. A user delete cascades.
    * `phoenix_kit_auth_smartid_attempts` - sign-in and link attempts, which live
      for minutes. Secrets are columns of their own so that the schema can
      encrypt and redact them (`session_secret`, `rp_challenge`,
      `initial_callback_url`); tokens are stored as SHA-256 hashes only, and
      their unique indexes are what makes a token a one-time value.
      `expected_identity_hash` is the keyed hash of the phone prefix and personal
      code typed for Mobile-ID: the certificate in the answer must be of exactly
      that identity.
    * `phoenix_kit_auth_smartid_counters` - durable per-day count of created SK
      sessions per environment and method. Attempt rows are deleted, so they
      cannot serve as the count behind the daily cap.
    * `phoenix_kit_auth_smartid_registrations` - a verified identity that is linked
      to no account, kept for at most one confirmation period while its holder
      is asked for an e-mail address (`PhoenixKitAuthSmartID.Registrations`). It
      holds the identity HASH and the verified names, never the personal code,
      and is tied to the browser by the hash of its binding. The mail link's
      token is stored as a SHA-256 hash only; its unique index and the deletion
      at use are what make the link single-use.

  `down/1` to 0 drops these four tables with their data: this chain owns them
  outright.

  ## Adding a version

  Version 1 is frozen once it is published. Add guarded statements at the end of
  `up_statements/1` and the reverse of them in `down_statements/2` under `target < 2` (and so
  on), with the comment that sets the marker back to the target. Raise `@current_version`,
  regenerate the manifest in `expected_schema.ex` (its header has the command) and extend
  `migrations_test.exs`.
  """

  use Ecto.Migration

  alias PhoenixKit.Migrations.ModuleChain
  alias PhoenixKit.Migrations.Postgres.Helpers

  @current_version 1
  @marker_prefix "auth_smartid_schema:"
  @version_table "phoenix_kit_auth_smartid_identities"
  @marker [marker_prefix: @marker_prefix]

  @doc "The version this code expects the schema to be at."
  @spec current_version() :: pos_integer()
  def current_version, do: @current_version

  @doc "The table that carries the `auth_smartid_schema:<N>` marker."
  @spec version_table() :: String.t()
  def version_table, do: @version_table

  @doc """
  The version the database is at, outside of a migration, through PhoenixKit's configured
  repo (the call `mix phoenix_kit.update` makes). `0` when the tables are absent or carry no
  marker. Raises `PhoenixKit.Migrations.ModuleChain.UnreadableError` when it cannot be read:
  a `0` there would have the update write a migration whose rollback drops the identities.
  """
  @spec migrated_version_runtime(keyword()) :: non_neg_integer()
  def migrated_version_runtime(opts \\ []),
    do: ModuleChain.migrated_version_runtime(@version_table, opts, @marker)

  @doc """
  Whether the tables are behind this code, for a page that has just failed to read them.
  `false` when that cannot be told.
  """
  @spec due?(keyword()) :: boolean()
  def due?(opts \\ []) do
    case ModuleChain.fetch_version(PhoenixKit.RepoHelper.repo(), @version_table, opts, @marker) do
      {:ok, version} -> version < @current_version
      {:error, _unreadable} -> false
    end
  end

  @doc "Applies every version up to `current_version/0`. Migration context only."
  @spec up(keyword()) :: :ok
  def up(opts \\ []) do
    prefix = ModuleChain.prefix!(opts)
    Helpers.ensure_uuid_v7_function(prefix)

    prefix
    |> up_statements()
    |> Enum.each(&execute/1)
  end

  @doc "Rolls back to `:version` (default 0). Migration context only."
  @spec down(keyword()) :: :ok
  def down(opts \\ []) do
    prefix = ModuleChain.prefix!(opts)
    target = Keyword.get(opts, :version, 0)

    prefix
    |> down_statements(target)
    |> Enum.each(&execute/1)
  end

  @doc "The SQL `up/1` executes, as data."
  @spec up_statements(String.t()) :: [String.t()]
  def up_statements(prefix \\ "public") do
    prefix = ModuleChain.prefix!(prefix: prefix)
    p = "#{prefix}."
    uuid_default = Helpers.uuid_v7_call(prefix)

    [
      """
      CREATE TABLE IF NOT EXISTS #{p}phoenix_kit_auth_smartid_identities (
        uuid uuid NOT NULL DEFAULT #{uuid_default},
        user_uuid uuid NOT NULL,
        identity_hash character varying(80) NOT NULL,
        environment character varying(8) NOT NULL,
        method character varying(16) NOT NULL DEFAULT 'smart_id',
        country character varying(2),
        given_name character varying(255),
        surname character varying(255),
        certificate_level character varying(32),
        last_used_at timestamp with time zone,
        other_method_used_at timestamp with time zone,
        inserted_at timestamp with time zone NOT NULL,
        updated_at timestamp with time zone NOT NULL,
        CONSTRAINT phoenix_kit_auth_smartid_identities_pkey PRIMARY KEY (uuid),
        CONSTRAINT phoenix_kit_auth_smartid_identities_user_uuid_fkey
          FOREIGN KEY (user_uuid) REFERENCES #{p}phoenix_kit_users (uuid) ON DELETE CASCADE,
        CONSTRAINT phoenix_kit_auth_smartid_identities_environment_check
          CHECK (environment IN ('demo', 'prod')),
        CONSTRAINT phoenix_kit_auth_smartid_identities_method_check
          CHECK (method IN ('smart_id', 'mobile_id'))
      )
      """,
      "CREATE UNIQUE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_identities_identity_hash_index ON #{p}phoenix_kit_auth_smartid_identities (identity_hash)",
      "CREATE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_identities_user_uuid_index ON #{p}phoenix_kit_auth_smartid_identities (user_uuid)",
      """
      CREATE TABLE IF NOT EXISTS #{p}phoenix_kit_auth_smartid_attempts (
        uuid uuid NOT NULL DEFAULT #{uuid_default},
        method character varying(16) NOT NULL,
        flow character varying(16) NOT NULL,
        intent character varying(16) NOT NULL,
        environment character varying(8) NOT NULL,
        user_uuid uuid,
        binding_hash bytea NOT NULL,
        sid_session_id text,
        device_link_base text,
        session_token text,
        session_secret text,
        rp_challenge text,
        rp_name text,
        hash_algorithm character varying(16),
        interactions text,
        callback_value_hash bytea,
        initial_callback_url text,
        expected_identity_hash character varying(80),
        finish_token_hash bytea,
        result jsonb,
        return_to text,
        status character varying(16) NOT NULL DEFAULT 'pending',
        expires_at timestamp with time zone NOT NULL,
        inserted_at timestamp with time zone NOT NULL,
        updated_at timestamp with time zone NOT NULL,
        CONSTRAINT phoenix_kit_auth_smartid_attempts_pkey PRIMARY KEY (uuid),
        CONSTRAINT phoenix_kit_auth_smartid_attempts_user_uuid_fkey
          FOREIGN KEY (user_uuid) REFERENCES #{p}phoenix_kit_users (uuid) ON DELETE CASCADE,
        CONSTRAINT phoenix_kit_auth_smartid_attempts_environment_check
          CHECK (environment IN ('demo', 'prod')),
        CONSTRAINT phoenix_kit_auth_smartid_attempts_method_check
          CHECK (method IN ('smart_id', 'mobile_id')),
        CONSTRAINT phoenix_kit_auth_smartid_attempts_flow_check
          CHECK (flow IN ('qr', 'web2app', 'phone')),
        CONSTRAINT phoenix_kit_auth_smartid_attempts_intent_check
          CHECK (intent IN ('login', 'link')),
        CONSTRAINT phoenix_kit_auth_smartid_attempts_status_check
          CHECK (status IN ('pending', 'verified'))
      )
      """,
      "CREATE UNIQUE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_attempts_finish_token_hash_index ON #{p}phoenix_kit_auth_smartid_attempts (finish_token_hash)",
      "CREATE UNIQUE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_attempts_callback_value_hash_index ON #{p}phoenix_kit_auth_smartid_attempts (callback_value_hash)",
      "CREATE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_attempts_binding_hash_index ON #{p}phoenix_kit_auth_smartid_attempts (binding_hash)",
      "CREATE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_attempts_expires_at_index ON #{p}phoenix_kit_auth_smartid_attempts (expires_at)",
      """
      CREATE TABLE IF NOT EXISTS #{p}phoenix_kit_auth_smartid_counters (
        uuid uuid NOT NULL DEFAULT #{uuid_default},
        day date NOT NULL,
        environment character varying(8) NOT NULL,
        method character varying(16) NOT NULL,
        count integer NOT NULL DEFAULT 0,
        inserted_at timestamp with time zone NOT NULL,
        updated_at timestamp with time zone NOT NULL,
        CONSTRAINT phoenix_kit_auth_smartid_counters_pkey PRIMARY KEY (uuid),
        CONSTRAINT phoenix_kit_auth_smartid_counters_environment_check
          CHECK (environment IN ('demo', 'prod')),
        CONSTRAINT phoenix_kit_auth_smartid_counters_method_check
          CHECK (method IN ('smart_id', 'mobile_id')),
        CONSTRAINT phoenix_kit_auth_smartid_counters_count_check CHECK (count >= 0)
      )
      """,
      "CREATE UNIQUE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_counters_day_environment_method_index ON #{p}phoenix_kit_auth_smartid_counters (day, environment, method)",
      """
      CREATE TABLE IF NOT EXISTS #{p}phoenix_kit_auth_smartid_registrations (
        uuid uuid NOT NULL DEFAULT #{uuid_default},
        environment character varying(8) NOT NULL,
        method character varying(16) NOT NULL DEFAULT 'smart_id',
        binding_hash bytea NOT NULL,
        identity_hash character varying(80) NOT NULL,
        country character varying(2),
        given_name character varying(255),
        surname character varying(255),
        certificate_level character varying(32),
        return_to text,
        email character varying(254),
        token_hash bytea,
        submit_count integer NOT NULL DEFAULT 0,
        mail_sent_at timestamp with time zone,
        expires_at timestamp with time zone NOT NULL,
        inserted_at timestamp with time zone NOT NULL,
        updated_at timestamp with time zone NOT NULL,
        CONSTRAINT phoenix_kit_auth_smartid_registrations_pkey PRIMARY KEY (uuid),
        CONSTRAINT phoenix_kit_auth_smartid_registrations_environment_check
          CHECK (environment IN ('demo', 'prod')),
        CONSTRAINT phoenix_kit_auth_smartid_registrations_method_check
          CHECK (method IN ('smart_id', 'mobile_id')),
        CONSTRAINT phoenix_kit_auth_smartid_registrations_submit_count_check CHECK (submit_count >= 0)
      )
      """,
      "CREATE UNIQUE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_registrations_binding_hash_index ON #{p}phoenix_kit_auth_smartid_registrations (binding_hash)",
      "CREATE UNIQUE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_registrations_token_hash_index ON #{p}phoenix_kit_auth_smartid_registrations (token_hash)",
      "CREATE INDEX IF NOT EXISTS phoenix_kit_auth_smartid_registrations_expires_at_index ON #{p}phoenix_kit_auth_smartid_registrations (expires_at)",
      "COMMENT ON TABLE #{p}#{@version_table} IS '#{@marker_prefix}#{@current_version}'"
    ]
  end

  @doc """
  The SQL `down/1` executes, as data, to go back to version `target`.

  Each version undoes its own statements, newest first, under `target < <that version>`.
  The tables are version 1's: only a target of 0 removes them, and with them every
  connected identity. A host that undoes a later version calls this with 1 or more.
  """
  @spec down_statements(String.t(), non_neg_integer()) :: [String.t()]
  def down_statements(prefix \\ "public", target \\ 0) do
    prefix = ModuleChain.prefix!(prefix: prefix)
    p = "#{prefix}."

    if target < 1 do
      [
        "DROP TABLE IF EXISTS #{p}phoenix_kit_auth_smartid_registrations",
        "DROP TABLE IF EXISTS #{p}phoenix_kit_auth_smartid_counters",
        "DROP TABLE IF EXISTS #{p}phoenix_kit_auth_smartid_attempts",
        "DROP TABLE IF EXISTS #{p}phoenix_kit_auth_smartid_identities"
      ]
    else
      []
    end
  end
end
