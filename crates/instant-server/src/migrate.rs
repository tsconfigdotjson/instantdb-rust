//! `instant-server migrate`: applies the original InstantDB Postgres schema.
//!
//! The upstream migrations (`LEGACY/server/resources/migrations/*.up.sql`,
//! Apache-2.0, unmodified) are compiled into the binary, so a prebuilt
//! release is the only file a self-hoster needs. This is the same procedure
//! as `scripts/apply-migrations.sh` (which CI and the Docker image use):
//!
//! - the same `schema_migrations (version int PRIMARY KEY, applied_at ...)`
//!   bookkeeping table, so either tool can continue after the other;
//! - the same order (numeric prefix ascending) and the same skip rule (a
//!   version already in `schema_migrations` is not re-run);
//! - each file runs in its own session, as `psql -f` does.
//!
//! One difference: a file and its `schema_migrations` row are sent as one
//! simple-protocol query, which Postgres runs as a single implicit
//! transaction, so a failing migration leaves nothing half-applied (psql
//! with ON_ERROR_STOP keeps the statements before the failure). No upstream
//! migration uses statements that refuse to run in a transaction block
//! (`CONCURRENTLY`, `ALTER TYPE ... ADD VALUE`, `VACUUM`) or its own
//! `BEGIN`/`COMMIT`; `migration_list_matches_directory` keeps the list
//! below in step with the directory.

use sqlx::{Connection, Executor, PgConnection};

macro_rules! migrations {
    ($($version:literal => $file:literal,)*) => {
        &[$(Migration {
            version: $version,
            file: $file,
            sql: include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../LEGACY/server/resources/migrations/",
                $file
            )),
        },)*]
    };
}

pub struct Migration {
    pub version: i32,
    pub file: &'static str,
    pub sql: &'static str,
}

/// Every upstream `*.up.sql`, in apply order.
pub static MIGRATIONS: &[Migration] = migrations! {
    1 => "01_bootstrap.up.sql",
    2 => "02_add_grabs.up.sql",
    3 => "03_add_transactions.up.sql",
    4 => "04_add_rules.up.sql",
    5 => "05_add_app_admin_tokens.up.sql",
    6 => "06_fix_ref_constraint_on_triples.up.sql",
    7 => "07_add_profiles.up.sql",
    8 => "08_add_createdAt_for_triples.up.sql",
    9 => "09_add_oauth_login.up.sql",
    10 => "10_add_app_oauth_login.up.sql",
    11 => "11_add_created_at_fields.up.sql",
    12 => "12_add_redirect_to_dev.up.sql",
    13 => "13_add_discovery_endpoint.up.sql",
    14 => "14_add_apps_created_at_index.up.sql",
    15 => "15_pkce.up.sql",
    16 => "16_add_stripe.up.sql",
    17 => "17_add_teams.up.sql",
    18 => "18_add_sent_at_to_invites.up.sql",
    19 => "19_add_app_email_templates.up.sql",
    20 => "20_add_name_to_app_email_templates.up.sql",
    21 => "21_change_sender_ownership_model.up.sql",
    22 => "22_drop_app_id_from_senders.up.sql",
    23 => "23_jsonb_dmerge_and_raise.up.sql",
    24 => "24_deep_merge_null.up.sql",
    25 => "25_byop_connection_string.up.sql",
    26 => "26_cli_auth.up.sql",
    27 => "27_inferred_type.up.sql",
    28 => "28_config.up.sql",
    29 => "29_clerk.up.sql",
    30 => "30_personal_access_tokens.up.sql",
    31 => "31_attrs_replica_full.up.sql",
    32 => "32_pgcrypto.up.sql",
    33 => "33_users_in_triples_flag.up.sql",
    34 => "34_hardcoded_objects.up.sql",
    35 => "35_cascade_delete.up.sql",
    36 => "36_checked_data_type.up.sql",
    37 => "37_remove_users_in_triples_flag.up.sql",
    38 => "38_uniqueing.up.sql",
    39 => "39_fix_extract_boolean.up.sql",
    40 => "40_checked_indexes.up.sql",
    41 => "41_primary_keys.up.sql",
    42 => "42_add_transactions_app_id_idx.up.sql",
    43 => "43_specify_public.up.sql",
    44 => "44_add_daily_app_transactions.up.sql",
    45 => "45_remove_entity_id_from_indexes.up.sql",
    46 => "46_add_created_at_index_to_transactions.up.sql",
    47 => "47_add_replica_id_to_daily_metrics.up.sql",
    48 => "48_add_dap_primary_key.up.sql",
    49 => "49_add_user_flags.up.sql",
    50 => "50_add_app_upload_urls.up.sql",
    51 => "51_add_triples_created_at_index.up.sql",
    52 => "52_add_app_files_to_sweep.up.sql",
    53 => "53_change_indexing_of_triple_nulls.up.sql",
    54 => "54_on_delete_reverse.up.sql",
    55 => "55_add_storage_sweeper.up.sql",
    56 => "56_nulls_first_indexes.up.sql",
    57 => "57_apps_deletion.up.sql",
    58 => "58_instant_oauth_provider.up.sql",
    59 => "59_is_required.up.sql",
    60 => "60_statistics.up.sql",
    61 => "61_seed_test_user.up.sql",
    62 => "62_seed_ephemeral_app_creator.up.sql",
    63 => "63_seed_homepage_app.up.sql",
    64 => "64_better_uuid_constraint.up.sql",
    65 => "65_drop_old_constraint.up.sql",
    66 => "66_indexing_jobs_error_data.up.sql",
    67 => "67_personal_access_token_lookup.up.sql",
    68 => "68_attrs_etype_label_schema.up.sql",
    69 => "69_attrs_etype_label_data.up.sql",
    70 => "70_improve_file_system_attrs.up.sql",
    71 => "71_add_required_file_size.up.sql",
    72 => "72_drop_not_null_from_required.up.sql",
    73 => "73_vae_uuids.up.sql",
    74 => "74_drop_old_vae_eav_indexes.up.sql",
    75 => "75_attr_soft_deletes.up.sql",
    76 => "76_attr_metadata.up.sql",
    77 => "77_add_sketch.up.sql",
    78 => "78_add_reverse_bins_to_sketch.up.sql",
    79 => "79_add_orgs.up.sql",
    80 => "80_org-invites.up.sql",
    81 => "81_denormalize_subscription.up.sql",
    82 => "82_org_subscriptions.up.sql",
    83 => "83_triples_pg_size.up.sql",
    84 => "84_index_pg_size_for_migration.up.sql",
    85 => "85_triples_size_trigger.up.sql",
    86 => "86_at_least_one_owner_on_org.up.sql",
    87 => "87_cleanup_pg_size_migration.up.sql",
    88 => "88_force_index_lookup_on_triple.up.sql",
    89 => "89_creator_or_org_on_app.up.sql",
    90 => "90_add_e_to_ave_index.up.sql",
    91 => "91_drop_ave_index.up.sql",
    92 => "92_editable_attrs.up.sql",
    93 => "93_sync_table.up.sql",
    94 => "94_drop_old_transactions_index.up.sql",
    95 => "95_log_entities_to_wal.up.sql",
    96 => "96_add_join_room_logs.up.sql",
    97 => "97_wal_logs_table.up.sql",
    98 => "98_clone_app_helpers.up.sql",
    99 => "99_indexing_jobs_context.up.sql",
    100 => "100_shorten-magic-code-lifetime.up.sql",
    101 => "101_editscript.up.sql",
    102 => "102_rule_versions.up.sql",
    103 => "103_static_auth.up.sql",
    104 => "104_rate_limit_keys.up.sql",
    105 => "105_seed_get_a_db_app_creator.up.sql",
    106 => "106_add_history.up.sql",
    107 => "107_add_email_verifications.up.sql",
    108 => "108_backfill_email_verifications.up.sql",
    109 => "109_add_webhooks.up.sql",
    110 => "110_triples_triggers_include_system_catalog.up.sql",
    111 => "111_add_app_email_verification_codes.up.sql",
    112 => "112_allow_null_sender_user_id.up.sql",
    113 => "113_drop_user_id_email_senders.up.sql",
    114 => "114_triples_size_updates_table.up.sql",
    115 => "115_add_app_status.up.sql",
    116 => "116_apps_replica_identity_full.up.sql",
    117 => "117_make_stripe_sub_data_nullable.up.sql",
    118 => "118_backups.up.sql",
    119 => "119_replica_identity.up.sql",
    120 => "120_app_files_to_copy.up.sql",
    121 => "121_app_backup_jobs.up.sql",
    122 => "122_app_backups_deletion.up.sql",
    123 => "123_app_restore_jobs.up.sql",
    124 => "124_add_custodian.up.sql",
    125 => "125_drop_triples_app_id_index.up.sql",
    126 => "126_indexing_jobs_available_index.up.sql",
};

const CREATE_BOOKKEEPING: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, applied_at timestamptz DEFAULT now());";

/// Applies every migration not yet recorded in `schema_migrations`.
/// Returns how many were applied.
pub async fn run(database_url: &str) -> anyhow::Result<usize> {
    let mut conn = PgConnection::connect(database_url).await?;
    // A database migrated by the original Clojure server records its state
    // in golang-migrate's `schema_migrations (version bigint, dirty bool)`,
    // which holds only the latest version: replaying from 1 would fail on
    // the first CREATE TABLE. Say so instead.
    let golang_migrate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'schema_migrations' \
         AND column_name = 'dirty')",
    )
    .fetch_one(&mut conn)
    .await?;
    if golang_migrate {
        anyhow::bail!(
            "schema_migrations was created by golang-migrate (the original Instant server's \
             migrator); this database is already migrated by it and `instant-server migrate` \
             cannot continue its history"
        );
    }
    // Held for the whole run so two nodes migrating at once take turns
    // (the second then finds everything applied). Released on disconnect.
    conn.execute("SELECT pg_advisory_lock(772677322)").await?;
    conn.execute(CREATE_BOOKKEEPING).await?;
    let applied: Vec<i32> = sqlx::query_scalar("SELECT version FROM schema_migrations")
        .fetch_all(&mut conn)
        .await?;

    let mut count = 0;
    for m in MIGRATIONS {
        if applied.contains(&m.version) {
            continue;
        }
        println!("applying {}", m.file);
        let mut file_conn = PgConnection::connect(database_url).await?;
        // The newline ends a trailing `--` comment; the `;` ends a final
        // statement written without one.
        let sql = format!(
            "{}\n;\nINSERT INTO schema_migrations (version) VALUES ({});",
            m.sql, m.version
        );
        file_conn
            .execute(sqlx::raw_sql(&sql))
            .await
            .map_err(|e| anyhow::anyhow!("{} failed: {e}", m.file))?;
        file_conn.close().await?;
        count += 1;
    }
    conn.close().await?;
    println!("done");
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::MIGRATIONS;

    /// The embedded list is exactly the directory's `*.up.sql` files, in
    /// `sort -n -t_ -k1` order with the numeric prefix as version (what
    /// scripts/apply-migrations.sh replays).
    #[test]
    fn migration_list_matches_directory() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../LEGACY/server/resources/migrations"
        );
        let mut files: Vec<(i32, String)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".up.sql"))
            .map(|f| (f.split('_').next().unwrap().parse().unwrap(), f))
            .collect();
        files.sort();
        let embedded: Vec<(i32, String)> = MIGRATIONS
            .iter()
            .map(|m| (m.version, m.file.to_string()))
            .collect();
        assert_eq!(embedded, files);
    }
}
