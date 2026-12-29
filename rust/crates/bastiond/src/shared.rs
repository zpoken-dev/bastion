//! Analyst decisions (feedback allowlists and threshold offsets) shared across replicas through
//! Redis, so feedback given to one replica applies on all of them.
//!
//! Redis is the source of truth for those decisions; each replica keeps a local copy that a
//! background thread refreshes every few seconds, so scoring never waits on Redis. Behavioural
//! per-entity state stays local: route each client to the same replica (e.g. Envoy ring-hash on
//! the client address) instead of sharing it.
//!
//! Keys: `{prefix}:tenants` (set), `{prefix}:allow:{tenant}` (hash entity -> expiry seconds,
//! `inf` = never), `{prefix}:offset:{tenant}` (hash surface -> offset).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use bastion_core::engine::{BastionSidecar, FEEDBACK_FP_STEP, FEEDBACK_TP_STEP, MAX_THRESHOLD_OFFSET};
use bastion_core::envoy::wall_clock_secs;

/// Atomically moves an offset by a step and clamps it to [0, max]; returns the new value.
const OFFSET_SCRIPT: &str = r"
local v = tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0') + tonumber(ARGV[2])
if v < 0 then v = 0 end
if v > tonumber(ARGV[3]) then v = tonumber(ARGV[3]) end
redis.call('HSET', KEYS[1], ARGV[1], tostring(v))
return tostring(v)
";

pub struct SharedDecisions {
    client: redis::Client,
    conn: Mutex<Option<redis::Connection>>,
    prefix: String,
    script: redis::Script,
}

impl SharedDecisions {
    pub fn connect(url: &str, prefix: &str) -> Result<Arc<Self>> {
        let client = redis::Client::open(url).context("invalid Redis URL")?;
        let me = Arc::new(Self {
            client,
            conn: Mutex::new(None),
            prefix: prefix.trim_end_matches(':').to_string(),
            script: redis::Script::new(OFFSET_SCRIPT),
        });
        me.with_conn(|c| redis::cmd("PING").query::<String>(c).map(|_| ()))
            .context("connecting to Redis")?;
        Ok(me)
    }

    fn key(&self, kind: &str, tenant: &str) -> String {
        format!("{}:{}:{}", self.prefix, kind, tenant)
    }

    /// Runs `f` on a live connection, reconnecting once if the cached one has failed.
    fn with_conn<T>(&self, f: impl Fn(&mut redis::Connection) -> redis::RedisResult<T>) -> Result<T> {
        let mut guard = match self.conn.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.client.get_connection_with_timeout(Duration::from_secs(2))?);
            }
            let conn = guard.as_mut().expect("connection set above");
            match f(conn) {
                Ok(v) => return Ok(v),
                Err(e) if attempt == 0 && (e.is_io_error() || e.is_connection_dropped()) => {
                    *guard = None;
                }
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!("the loop returns on its second attempt")
    }

    /// Publishes the result of one feedback call and returns the shared threshold offset.
    pub fn publish_feedback(
        &self,
        tenant: &str,
        surface: &str,
        is_false_positive: bool,
        allowlist: &serde_json::Value,
    ) -> Result<f32> {
        let allow_key = self.key("allow", tenant);
        let offset_key = self.key("offset", tenant);
        let tenants_key = format!("{}:tenants", self.prefix);
        let step = if is_false_positive { FEEDBACK_FP_STEP } else { -FEEDBACK_TP_STEP };
        let entity = allowlist.get("entity_id").and_then(|v| v.as_str()).map(str::to_string);
        let action = allowlist.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let expiry = allowlist
            .get("expires_at")
            .and_then(|v| v.as_f64())
            .map(|v| v.to_string())
            .unwrap_or_else(|| "inf".to_string());
        let offset: String = self.with_conn(|c| {
            redis::cmd("SADD").arg(&tenants_key).arg(tenant).query::<()>(c)?;
            if let Some(eid) = &entity {
                match action {
                    "added" => redis::cmd("HSET").arg(&allow_key).arg(eid).arg(&expiry).query::<()>(c)?,
                    "removed" | "not_listed" => redis::cmd("HDEL").arg(&allow_key).arg(eid).query::<()>(c)?,
                    _ => {}
                }
            }
            self.script
                .key(&offset_key)
                .arg(surface)
                .arg(step)
                .arg(MAX_THRESHOLD_OFFSET)
                .invoke::<String>(c)
        })?;
        Ok(offset.parse().unwrap_or(0.0))
    }

    /// Copies every tenant's shared decisions into the engine and prunes expired entries.
    pub fn sync_into(&self, sidecar: &BastionSidecar) -> Result<usize> {
        let tenants: Vec<String> =
            self.with_conn(|c| redis::cmd("SMEMBERS").arg(format!("{}:tenants", self.prefix)).query(c))?;
        let now = wall_clock_secs();
        for t in &tenants {
            let (allow_raw, off_raw): (HashMap<String, String>, HashMap<String, String>) = self.with_conn(|c| {
                let a = redis::cmd("HGETALL").arg(self.key("allow", t)).query(c)?;
                let o = redis::cmd("HGETALL").arg(self.key("offset", t)).query(c)?;
                Ok((a, o))
            })?;
            let mut allow = HashMap::with_capacity(allow_raw.len());
            let mut expired = Vec::new();
            for (k, v) in allow_raw {
                let exp: f64 = v.parse().unwrap_or(f64::INFINITY);
                if exp > now {
                    allow.insert(k, exp);
                } else {
                    expired.push(k);
                }
            }
            if !expired.is_empty() {
                let key = self.key("allow", t);
                self.with_conn(|c| redis::cmd("HDEL").arg(&key).arg(&expired).query::<()>(c))?;
            }
            let offsets: HashMap<String, f32> =
                off_raw.into_iter().filter_map(|(k, v)| v.parse().ok().map(|f| (k, f))).collect();
            sidecar.apply_shared_decisions(t, &allow, &offsets);
        }
        Ok(tenants.len())
    }

    /// Refreshes the engine from Redis every `every` until the process exits. Errors are logged
    /// and retried; local decisions keep working meanwhile.
    pub fn spawn_sync_thread(self: &Arc<Self>, sidecar: Arc<BastionSidecar>, every: Duration) {
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("bastion-shared-sync".to_string())
            .spawn(move || {
                let mut failing = false;
                loop {
                    match me.sync_into(&sidecar) {
                        Ok(_) if failing => {
                            eprintln!("bastiond: shared decisions: Redis sync recovered");
                            failing = false;
                        }
                        Ok(_) => {}
                        Err(e) if !failing => {
                            eprintln!("bastiond: shared decisions: Redis sync failed: {e:#}");
                            failing = true;
                        }
                        Err(_) => {}
                    }
                    std::thread::sleep(every);
                }
            })
            .expect("spawning the shared-decisions sync thread");
    }
}
