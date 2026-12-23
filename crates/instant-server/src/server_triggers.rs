//! Installing this server's triggers on tables that live nodes write to.
//!
//! Every node runs the bootstrap when it starts, while the other nodes keep
//! serving, so it must never leave a moment in which a write commits without
//! its trigger: the change log would miss the write, and no subscription,
//! sync table or webhook would hear of it (main run 51084754439). Legacy
//! reads changes off the WAL, which a booting node can't interrupt. So:
//!
//! - triggers that are already as this build defines them are left alone and
//!   their table isn't locked, which is what almost every boot finds;
//! - anything else is replaced in one transaction that first locks out the
//!   table's writers. A write runs under the old function and triggers or
//!   under the new ones, never without triggers or with a mix of the two.

use instant_core::error::Result;

/// One table's triggers and the function they call.
pub struct TriggerSet {
    pub table: &'static str,
    /// `CREATE OR REPLACE FUNCTION ...`
    pub function: &'static str,
    /// `(name, definition)`. The definition is what follows the name in
    /// `CREATE TRIGGER`, spelled as `pg_get_triggerdef(oid, true)` prints it
    /// (that is how an up-to-date trigger is recognised; another spelling
    /// still works but replaces the trigger on every boot).
    pub triggers: &'static [(&'static str, &'static str)],
    /// Triggers of earlier versions, dropped in the same transaction.
    pub retired: &'static [&'static str],
}

impl TriggerSet {
    /// Bring the database to this definition. Callers hold the bootstrap
    /// advisory lock, so two nodes never do this at once.
    pub async fn ensure(&self, pool: &sqlx::PgPool) -> Result<()> {
        let table = self.table;
        let mut tx = pool.begin().await?;
        let mut stale = vec![];
        for (name, definition) in self.triggers {
            let current: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                   SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass($1) AND tgname = $2 AND tgenabled = 'O'
                      AND pg_get_triggerdef(oid, true) = $3)",
            )
            .bind(table)
            .bind(name)
            .bind(format!("CREATE TRIGGER {name} {definition}"))
            .fetch_one(&mut *tx)
            .await?;
            if !current {
                stale.push((name, definition));
            }
        }
        let retired: Vec<String> = sqlx::query_scalar(
            "SELECT tgname::text FROM pg_trigger
              WHERE tgrelid = to_regclass($1) AND tgname = ANY($2)",
        )
        .bind(table)
        .bind(self.retired)
        .fetch_all(&mut *tx)
        .await?;

        // Before the function changes: a replaced function may not fit the
        // triggers it replaces. DROP TRIGGER needs ACCESS EXCLUSIVE, taken up
        // front because upgrading to it could deadlock with a transaction
        // that has read the table and is about to write it.
        if !retired.is_empty() {
            sqlx::query(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
                .execute(&mut *tx)
                .await?;
        } else if !stale.is_empty() {
            sqlx::query(&format!("LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE"))
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(self.function).execute(&mut *tx).await?;
        for name in retired {
            sqlx::query(&format!("DROP TRIGGER {name} ON {table}"))
                .execute(&mut *tx)
                .await?;
        }
        for (name, definition) in stale {
            sqlx::query(&format!("CREATE OR REPLACE TRIGGER {name} {definition}"))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::Value;
    use sqlx::postgres::{PgConnectOptions, PgListener, PgPoolOptions};
    use sqlx::PgPool;
    use uuid::Uuid;

    /// A schema of its own holding empty copies of the tables that get
    /// triggers. The bootstrap names every table unqualified, so on this pool
    /// it works on the copies, and a test can put them in any earlier state
    /// without touching the tables the other tests share.
    struct Sandbox {
        pool: PgPool,
        schema: String,
        app_id: Uuid,
    }

    impl Sandbox {
        async fn new() -> Self {
            let url = std::env::var("DATABASE_URL")
                .unwrap_or_else(|_| "postgres://instant:instant@localhost:5432/instant".into());
            let app_id = Uuid::new_v4();
            let schema = format!("rust_test_boot_{}", app_id.simple());
            let options: PgConnectOptions = url.parse().expect("DATABASE_URL");
            let pool = PgPoolOptions::new()
                .max_connections(10)
                .connect_with(options.options([("search_path", format!("{schema},public"))]))
                .await
                .expect("connect postgres");
            let copies: String = ["triples", "rules", "apps", "webhooks"]
                .iter()
                .map(|t| {
                    format!("CREATE TABLE {schema}.{t} (LIKE public.{t} INCLUDING DEFAULTS);\n")
                })
                .collect();
            run(
                &pool,
                &format!(
                    "CREATE SCHEMA {schema};
                     {copies}
                     INSERT INTO {schema}.apps (id, title) VALUES ('{app_id}', 'boot');
                     INSERT INTO {schema}.rules (app_id, code) VALUES ('{app_id}', '{{}}');
                     INSERT INTO {schema}.webhooks (id, app_id, topics, actions, sink)
                     VALUES ('{app_id}', '{app_id}', 0, '{{create}}', '{{}}');
                     INSERT INTO {schema}.triples
                       (app_id, entity_id, attr_id, value, value_md5, ea, eav, av, ave, vae)
                     VALUES ('{app_id}', '{app_id}', '{app_id}', '0', '',
                             true, false, false, false, false);"
                ),
            )
            .await;
            let sandbox = Sandbox {
                pool,
                schema,
                app_id,
            };
            sandbox.boot().await;
            sandbox
        }

        /// The part of a node's boot that installs triggers.
        async fn boot(&self) {
            crate::service::ensure_server_tables(&self.pool)
                .await
                .expect("ensure_server_tables");
            crate::webhooks::ensure_tables(&self.pool)
                .await
                .expect("webhooks::ensure_tables");
        }

        /// This server's triggers on the copies, as `name -> definition`.
        async fn triggers(&self) -> HashMap<String, String> {
            sqlx::query_as::<_, (String, String)>(
                "SELECT t.tgname::text, pg_get_triggerdef(t.oid)
                   FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
                  WHERE c.relnamespace = $1::text::regnamespace",
            )
            .bind(&self.schema)
            .fetch_all(&self.pool)
            .await
            .expect("read triggers")
            .into_iter()
            .collect()
        }

        /// Boot over and over, each time from the state `outdate` leaves,
        /// while other connections write to all four tables; then check that
        /// every write was logged or announced exactly once.
        async fn boots_miss_no_write(&self, outdate: &str) {
            let current = self.triggers().await;
            assert_eq!(current.len(), 6, "{current:?}");
            let mut listener = PgListener::connect_with(&self.pool).await.expect("listen");
            let channels = ["instant_rules", "instant_app_status", "instant_webhooks"];
            listener.listen_all(channels).await.expect("listen_all");

            let stop = Arc::new(AtomicBool::new(false));
            let tx_ids = Arc::new(AtomicI64::new(0));
            let mut triple_writers = vec![];
            for _ in 0..4 {
                let (pool, stop, tx_ids) = (self.pool.clone(), stop.clone(), tx_ids.clone());
                triple_writers.push(tokio::spawn(async move {
                    while !stop.load(Ordering::Relaxed) {
                        let tx_id = tx_ids.fetch_add(1, Ordering::Relaxed) + 1;
                        let mut tx = pool.begin().await.expect("begin");
                        sqlx::query("SELECT set_config('instant.rust_tx_id', $1, true)")
                            .bind(tx_id.to_string())
                            .execute(&mut *tx)
                            .await
                            .expect("tag tx");
                        sqlx::query("UPDATE triples SET value = to_jsonb($1::bigint)")
                            .bind(tx_id)
                            .execute(&mut *tx)
                            .await
                            .expect("a write during a boot");
                        tx.commit().await.expect("commit");
                    }
                }));
            }
            let mut notifying_writers = vec![];
            for (channel, write) in [
                (channels[0], "UPDATE rules SET code = code"),
                (
                    channels[1],
                    "UPDATE apps SET status =
                       CASE status WHEN 'active' THEN 'disabled' ELSE 'active' END",
                ),
                (channels[2], "UPDATE webhooks SET topics = topics + 1"),
            ] {
                let (pool, stop) = (self.pool.clone(), stop.clone());
                notifying_writers.push(tokio::spawn(async move {
                    let mut writes = 0usize;
                    while !stop.load(Ordering::Relaxed) {
                        sqlx::query(write)
                            .execute(&pool)
                            .await
                            .expect("a write during a boot");
                        writes += 1;
                    }
                    (channel, writes)
                }));
            }

            for _ in 0..20 {
                run(&self.pool, outdate).await;
                assert_ne!(self.triggers().await, current, "outdate changed nothing");
                self.boot().await;
                assert_eq!(self.triggers().await, current);
            }
            stop.store(true, Ordering::Relaxed);
            for w in triple_writers {
                w.await.expect("triples writer");
            }

            let logged: HashMap<i64, Vec<String>> = sqlx::query_as::<_, (i64, Vec<String>)>(
                "SELECT tx_id, array_agg(action ORDER BY seq) FROM rust_tx_changes GROUP BY tx_id",
            )
            .fetch_all(&self.pool)
            .await
            .expect("read change log")
            .into_iter()
            .collect();
            let written = tx_ids.load(Ordering::Relaxed);
            let wrong: Vec<_> = (1..=written)
                .filter(|id| {
                    logged.get(id).map(Vec::as_slice)
                        != Some(&["removed".to_string(), "added".to_string()])
                })
                .map(|id| (id, logged.get(&id)))
                .collect();
            assert!(
                wrong.is_empty(),
                "{} of {written} txs not logged exactly once: {wrong:?}",
                wrong.len()
            );

            let mut written = HashMap::new();
            for w in notifying_writers {
                let (channel, writes) = w.await.expect("notifying writer");
                written.insert(channel.to_string(), writes);
            }
            // notices arrive in commit order: this one ends the list
            sqlx::query("SELECT pg_notify($1, $2)")
                .bind(channels[0])
                .bind(format!("{{\"end\":\"{}\"}}", self.app_id))
                .execute(&self.pool)
                .await
                .expect("end marker");
            let mut announced: HashMap<String, usize> = HashMap::new();
            loop {
                let notice = tokio::time::timeout(Duration::from_secs(30), listener.recv())
                    .await
                    .expect("the end marker arrives")
                    .expect("recv");
                let payload: Value = serde_json::from_str(notice.payload()).expect("payload");
                // (other tests share the channels)
                let ours = |key: &str| payload[key] == self.app_id.to_string();
                if ours("end") {
                    break;
                }
                if ours("app_id") {
                    *announced.entry(notice.channel().to_string()).or_default() += 1;
                }
            }
            assert_eq!(announced, written, "notices vs committed writes");
        }

        async fn drop(self) {
            run(&self.pool, &format!("DROP SCHEMA {} CASCADE", self.schema)).await;
        }
    }

    async fn run(pool: &PgPool, sql: &str) {
        sqlx::raw_sql(sql).execute(pool).await.expect(sql);
    }

    /// Main run 51084754439: a boot dropped and re-created the capture
    /// triggers in separate transactions while another node (there, another
    /// test) was writing, and a write that committed in between was logged
    /// nowhere. Here every boot finds triggers with another definition (an
    /// argument the functions ignore), so it has to replace all of them.
    #[tokio::test]
    async fn a_boot_that_replaces_triggers_misses_no_write() {
        let sandbox = Sandbox::new().await;
        sandbox
            .boots_miss_no_write(
                "CREATE OR REPLACE TRIGGER rust_capture_ins AFTER INSERT ON triples
                   REFERENCING NEW TABLE AS new_rows
                   FOR EACH STATEMENT EXECUTE FUNCTION rust_capture_triple_change('old');
                 CREATE OR REPLACE TRIGGER rust_capture_upd AFTER UPDATE ON triples
                   REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
                   FOR EACH STATEMENT EXECUTE FUNCTION rust_capture_triple_change('old');
                 CREATE OR REPLACE TRIGGER rust_capture_del AFTER DELETE ON triples
                   REFERENCING OLD TABLE AS old_rows
                   FOR EACH STATEMENT EXECUTE FUNCTION rust_capture_triple_change('old');
                 CREATE OR REPLACE TRIGGER rust_rules_trigger
                   AFTER INSERT OR UPDATE OR DELETE ON rules
                   FOR EACH ROW EXECUTE FUNCTION rust_notify_rules_changed('old');
                 CREATE OR REPLACE TRIGGER rust_app_status_trigger AFTER UPDATE OF status ON apps
                   FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
                   EXECUTE FUNCTION rust_notify_app_status('old');
                 CREATE OR REPLACE TRIGGER rust_webhooks_changed_trigger
                   AFTER INSERT OR UPDATE OR DELETE ON webhooks
                   FOR EACH ROW EXECUTE FUNCTION rust_notify_webhooks_changed('old');",
            )
            .await;
        sandbox.drop().await;
    }

    /// Upgrading from the row-level `rust_capture_trigger` (before #11) while
    /// a node of that version is writing: its trigger calls the same function,
    /// whose new body reads transition tables a row-level trigger doesn't
    /// have, so replacing the function first made those writes fail. Nor may
    /// a write be logged by both the old and the new triggers.
    #[tokio::test]
    async fn an_upgrade_from_the_row_level_trigger_misses_no_write() {
        let sandbox = Sandbox::new().await;
        sandbox
            .boots_miss_no_write(
                "LOCK TABLE triples IN ACCESS EXCLUSIVE MODE;
                 DROP TRIGGER rust_capture_ins ON triples;
                 DROP TRIGGER rust_capture_upd ON triples;
                 DROP TRIGGER rust_capture_del ON triples;
                 CREATE OR REPLACE FUNCTION rust_capture_triple_change() RETURNS trigger AS $fn$
                 DECLARE txid_setting text;
                 BEGIN
                   txid_setting := current_setting('instant.rust_tx_id', true);
                   IF txid_setting IS NULL OR txid_setting = '' THEN
                     RETURN NULL;
                   END IF;
                   IF TG_OP = 'UPDATE' AND NEW.value IS DISTINCT FROM OLD.value THEN
                     INSERT INTO rust_tx_changes
                       (tx_id, app_id, entity_id, attr_id, value, created_at, action)
                     VALUES (txid_setting::bigint, OLD.app_id, OLD.entity_id, OLD.attr_id,
                             OLD.value, OLD.created_at, 'removed'),
                            (txid_setting::bigint, NEW.app_id, NEW.entity_id, NEW.attr_id,
                             NEW.value, NEW.created_at, 'added');
                   END IF;
                   RETURN NULL;
                 END $fn$ LANGUAGE plpgsql;
                 CREATE TRIGGER rust_capture_trigger AFTER INSERT OR UPDATE OR DELETE ON triples
                   FOR EACH ROW EXECUTE FUNCTION rust_capture_triple_change();",
            )
            .await;
        sandbox.drop().await;
    }

    /// A node booting on an up-to-date database takes no lock that waits for
    /// a writer: such a lock request would also hold up every write queued
    /// behind it for as long as the oldest open transaction runs.
    #[tokio::test]
    async fn a_boot_on_an_up_to_date_database_waits_for_no_writer() {
        let sandbox = Sandbox::new().await;
        let mut writer = sandbox.pool.begin().await.expect("begin");
        for write in [
            "SELECT set_config('instant.rust_tx_id', '1', true)",
            "UPDATE triples SET value = '1'",
            "UPDATE rules SET code = code",
            "UPDATE apps SET status = 'disabled'",
            "UPDATE webhooks SET topics = 1",
        ] {
            sqlx::query(write)
                .execute(&mut *writer)
                .await
                .expect("write");
        }
        tokio::time::timeout(Duration::from_secs(15), sandbox.boot())
            .await
            .expect("the boot waits for an open transaction");
        writer.commit().await.expect("commit");
        sandbox.drop().await;
    }
}
