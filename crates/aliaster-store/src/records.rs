//! Case, identity, quota, and mail-ref rows the engine needs.
//!
//! SQL stays in this crate. `aliaster-engine` borrows a [`StoreWrite`]
//! inside `BEGIN IMMEDIATE` and does not open vendor connections.

use crate::outbox::{self, NewOperation};
use crate::schema::{self, touch_now};
use crate::util::{sql_err, utc_now};
use aliaster_core::{AliasterError, ErrorCode, HiddenTransportAddress};
use rusqlite::{Connection, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

static MINT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, PartialEq, Eq)]
pub struct StoredOperation {
    pub request_id: String,
    pub case_id: String,
    pub kind: String,
    pub state: String,
    pub identity: Option<String>,
    pub identity_id: Option<String>,
    pub mailbox: Option<String>,
    pub mailbox_account: Option<String>,
    pub recipient: Option<String>,
    pub source_thread_id: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub outbound_message_id: String,
    pub provider_message_id: Option<String>,
    pub provider_thread_id: Option<String>,
    pub service_message_id: Option<String>,
    pub service_thread_id: Option<String>,
    pub policy_decision: Option<String>,
    pub error_code: Option<String>,
    pub error_class: Option<String>,
    pub agent: String,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for StoredOperation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredOperation")
            .field("request_id", &self.request_id)
            .field("case_id", &self.case_id)
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("identity", &self.identity)
            .field("agent", &self.agent)
            .field("error_code", &self.error_code)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct StoredCase {
    pub case_id: String,
    pub identity: Option<String>,
    pub identity_id: Option<String>,
    pub recipient: Option<String>,
    pub status: String,
    pub agent: Option<String>,
    pub gmail_thread_id: Option<String>,
    pub provider: Option<String>,
}

impl std::fmt::Debug for StoredCase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredCase")
            .field("case_id", &self.case_id)
            .field("identity", &self.identity)
            .field("status", &self.status)
            .field("agent", &self.agent)
            .finish()
    }
}

/// Stored reverse-alias hop and the real recipient it reaches.
///
/// Debug omits both addresses. The hop must not enter an agent payload.
pub struct ReplyHop {
    pub case_id: String,
    pub recipient: Option<String>,
    pub reverse_alias: HiddenTransportAddress,
}

impl Clone for ReplyHop {
    fn clone(&self) -> Self {
        Self {
            case_id: self.case_id.clone(),
            recipient: self.recipient.clone(),
            reverse_alias: self.reverse_alias.clone(),
        }
    }
}

impl std::fmt::Debug for ReplyHop {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReplyHop")
            .field("case_id", &self.case_id)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailRefRow {
    pub service_ref: String,
    pub kind: String,
    pub provider: String,
    pub provider_id: String,
    pub mailbox_account: String,
    pub identity_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityStateRow {
    pub identity_id: String,
    pub state: String,
    pub version: i64,
    pub linked_identity_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CaseWrite<'a> {
    pub case_id: &'a str,
    pub identity: Option<&'a str>,
    pub identity_id: Option<&'a str>,
    pub recipient: Option<&'a str>,
    pub status: Option<&'a str>,
    pub agent: Option<&'a str>,
    pub gmail_thread_id: Option<&'a str>,
    pub provider: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct OperationPatch {
    pub to_state: String,
    pub error_code: Option<String>,
    pub error_class: Option<String>,
    pub provider_message_id: Option<String>,
    pub provider_thread_id: Option<String>,
    pub service_message_id: Option<String>,
    pub service_thread_id: Option<String>,
}

const OPERATION_SQL: &str = "
    SELECT request_id, case_id, kind, state, identity, identity_id, mailbox,
           mailbox_account, recipient, source_thread_id, subject, body,
           outbound_message_id, provider_message_id, provider_thread_id,
           service_message_id, service_thread_id, policy_decision, error_code,
           error_class, agent, created_at, updated_at
    FROM operations
";

pub struct StoreWrite<'a> {
    tx: Transaction<'a>,
}

impl<'a> StoreWrite<'a> {
    pub(crate) fn new(tx: Transaction<'a>) -> Self {
        Self { tx }
    }

    pub(crate) fn commit(self) -> Result<(), AliasterError> {
        self.tx.commit().map_err(sql_err)
    }

    pub fn get_operation(
        &self,
        request_id: &str,
    ) -> Result<Option<StoredOperation>, AliasterError> {
        fetch_operation(&self.tx, request_id)
    }

    pub fn insert_operation(&self, op: &NewOperation) -> Result<(), AliasterError> {
        outbox::insert_operation(&self.tx, op)
    }

    pub fn claim_operation(
        &self,
        request_id: &str,
        from_state: &str,
        to_state: &str,
    ) -> Result<Option<String>, AliasterError> {
        outbox::claim_operation(&self.tx, request_id, from_state, to_state)
    }

    pub fn transition(
        &self,
        request_id: &str,
        patch: &OperationPatch,
    ) -> Result<StoredOperation, AliasterError> {
        apply_transition(&self.tx, request_id, patch)
    }

    pub fn get_case(&self, case_id: &str) -> Result<Option<StoredCase>, AliasterError> {
        fetch_case(&self.tx, case_id)
    }

    pub fn upsert_case(&self, write: &CaseWrite<'_>) -> Result<(), AliasterError> {
        upsert_case(&self.tx, write)
    }

    pub fn record_event(
        &self,
        case_id: &str,
        event_type: &str,
        agent: &str,
        from_status: Option<&str>,
        to_status: Option<&str>,
        reason: Option<&str>,
    ) -> Result<(), AliasterError> {
        outbox::record_case_event(
            &self.tx,
            case_id,
            event_type,
            agent,
            from_status,
            to_status,
            reason,
        )
    }

    pub fn consume_quota(
        &self,
        agent: &str,
        utc_date: &str,
        limit: u64,
    ) -> Result<bool, AliasterError> {
        consume_quota(&self.tx, agent, utc_date, limit)
    }

    pub fn ensure_mail_ref(
        &self,
        kind: &str,
        provider: &str,
        provider_id: &str,
        mailbox_account: Option<&str>,
        identity_id: Option<&str>,
    ) -> Result<String, AliasterError> {
        ensure_mail_ref(
            &self.tx,
            kind,
            provider,
            provider_id,
            mailbox_account,
            identity_id,
        )
    }

    pub fn resolve_ref(&self, service_ref: &str) -> Result<MailRefRow, AliasterError> {
        require_ref(&self.tx, service_ref)
    }

    pub fn record_transport_address(&self, address: &str) -> Result<(), AliasterError> {
        record_transport_address(&self.tx, address)
    }

    pub fn store_reverse_alias(
        &self,
        case_id: &str,
        address: &str,
        recipient: &str,
    ) -> Result<(), AliasterError> {
        store_reverse_alias(&self.tx, case_id, address, recipient)
    }

    pub fn identity_state(
        &self,
        identity_id: &str,
    ) -> Result<Option<IdentityStateRow>, AliasterError> {
        fetch_identity_state(&self.tx, identity_id)
    }

    pub fn upsert_identity_state(
        &self,
        identity_id: &str,
        state: &str,
        version: i64,
        linked_identity_id: Option<&str>,
    ) -> Result<(), AliasterError> {
        upsert_identity_state(&self.tx, identity_id, state, version, linked_identity_id)
    }

    pub fn record_identity_event(
        &self,
        identity_id: &str,
        event_type: &str,
        from_state: Option<&str>,
        to_state: Option<&str>,
        agent: &str,
        reason: Option<&str>,
    ) -> Result<(), AliasterError> {
        record_identity_event(
            &self.tx,
            identity_id,
            event_type,
            from_state,
            to_state,
            agent,
            reason,
        )
    }

    pub fn has_lifecycle_transition(&self, identity_id: &str) -> Result<bool, AliasterError> {
        has_event(&self.tx, identity_id, "lifecycle_transition")
    }

    pub fn attempt_version(&self, case_id: &str, request_id: &str) -> Result<i64, AliasterError> {
        outbox::attempt_version(&self.tx, case_id, request_id)
    }

    pub fn record_unfound(
        &self,
        request_id: &str,
        attempt: i64,
        actor: &str,
    ) -> Result<(), AliasterError> {
        outbox::record_unfound(&self.tx, request_id, attempt, actor)
    }

    pub fn finished_attempt_holds(
        &self,
        request_id: &str,
        attempt: i64,
    ) -> Result<bool, AliasterError> {
        outbox::finished_attempt_holds(&self.tx, request_id, attempt)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), AliasterError> {
        schema::upsert_meta(&self.tx, key, value, &utc_now())
    }
}

pub fn fetch_operation(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<StoredOperation>, AliasterError> {
    let sql = format!("{OPERATION_SQL} WHERE request_id = ?");
    conn.query_row(&sql, [request_id], map_operation)
        .optional()
        .map_err(sql_err)
}

pub fn list_operations(conn: &Connection) -> Result<Vec<StoredOperation>, AliasterError> {
    let sql = format!("{OPERATION_SQL} ORDER BY request_id");
    let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
    let rows = stmt
        .query_map([], map_operation)
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(rows)
}

pub fn fetch_case(conn: &Connection, case_id: &str) -> Result<Option<StoredCase>, AliasterError> {
    conn.query_row(
        "SELECT case_id, identity, identity_id, recipient, status, agent, gmail_thread_id, provider
         FROM cases WHERE case_id = ?",
        [case_id],
        |row| {
            let status: Option<String> = row.get(4)?;
            Ok(StoredCase {
                case_id: row.get(0)?,
                identity: row.get(1)?,
                identity_id: row.get(2)?,
                recipient: row.get(3)?,
                status: status.unwrap_or_else(|| "open".to_string()),
                agent: row.get(5)?,
                gmail_thread_id: row.get(6)?,
                provider: row.get(7)?,
            })
        },
    )
    .optional()
    .map_err(sql_err)
}

pub fn list_identity_states(conn: &Connection) -> Result<Vec<IdentityStateRow>, AliasterError> {
    let mut stmt = conn
        .prepare(
            "SELECT identity_id, state, version, linked_identity_id
             FROM identity_state ORDER BY identity_id",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(IdentityStateRow {
                identity_id: row.get(0)?,
                state: row.get(1)?,
                version: row.get(2)?,
                linked_identity_id: row.get(3)?,
            })
        })
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(rows)
}

pub fn fetch_identity_state(
    conn: &Connection,
    identity_id: &str,
) -> Result<Option<IdentityStateRow>, AliasterError> {
    conn.query_row(
        "SELECT identity_id, state, version, linked_identity_id
         FROM identity_state WHERE identity_id = ?",
        [identity_id],
        |row| {
            Ok(IdentityStateRow {
                identity_id: row.get(0)?,
                state: row.get(1)?,
                version: row.get(2)?,
                linked_identity_id: row.get(3)?,
            })
        },
    )
    .optional()
    .map_err(sql_err)
}

pub fn quota_used(conn: &Connection, agent: &str, utc_date: &str) -> Result<i64, AliasterError> {
    let principal = agent.trim().to_lowercase();
    let used = conn
        .query_row(
            "SELECT used FROM agent_daily_quota WHERE agent = ? AND utc_date = ?",
            [&principal, utc_date.trim()],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(sql_err)?;
    Ok(used.unwrap_or(0))
}

pub fn known_provider_threads(
    conn: &Connection,
    identity_id: &str,
) -> Result<Vec<String>, AliasterError> {
    let mut stmt = conn
        .prepare(
            "SELECT mail_refs.provider_id
             FROM mail_refs
             JOIN mail_ref_identities
               ON mail_ref_identities.service_ref = mail_refs.service_ref
             WHERE mail_refs.kind = 'thread' AND mail_ref_identities.identity_id = ?
             ORDER BY mail_refs.provider_id",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([identity_id], |row| row.get::<_, String>(0))
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(rows)
}

pub fn transport_domains(conn: &Connection) -> Result<Vec<String>, AliasterError> {
    let mut stmt = conn
        .prepare("SELECT DISTINCT domain FROM transport_addresses ORDER BY domain")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(rows)
}

pub fn transport_digests(conn: &Connection) -> Result<Vec<[u8; 32]>, AliasterError> {
    let mut stmt = conn
        .prepare("SELECT digest FROM transport_addresses ORDER BY digest")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    let mut digests = Vec::new();
    for hex in rows {
        if let Some(digest) = decode_hex_32(&hex) {
            digests.push(digest);
        }
    }
    Ok(digests)
}

pub fn require_ref(conn: &Connection, service_ref: &str) -> Result<MailRefRow, AliasterError> {
    let found = conn
        .query_row(
            "SELECT service_ref, kind, provider, provider_id, mailbox_account, identity_id
             FROM mail_refs WHERE service_ref = ?",
            [service_ref.trim()],
            map_ref,
        )
        .optional()
        .map_err(sql_err)?;
    found.ok_or_else(|| {
        AliasterError::new(ErrorCode::MailRefNotFound, "mail reference was not found")
    })
}

fn map_operation(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredOperation> {
    Ok(StoredOperation {
        request_id: row.get(0)?,
        case_id: row.get(1)?,
        kind: row.get(2)?,
        state: row.get(3)?,
        identity: row.get(4)?,
        identity_id: row.get(5)?,
        mailbox: row.get(6)?,
        mailbox_account: row.get(7)?,
        recipient: row.get(8)?,
        source_thread_id: row.get(9)?,
        subject: row.get(10)?,
        body: row.get(11)?,
        outbound_message_id: row.get(12)?,
        provider_message_id: row.get(13)?,
        provider_thread_id: row.get(14)?,
        service_message_id: row.get(15)?,
        service_thread_id: row.get(16)?,
        policy_decision: row.get(17)?,
        error_code: row.get(18)?,
        error_class: row.get(19)?,
        agent: row.get(20)?,
        created_at: row.get(21)?,
        updated_at: row.get(22)?,
    })
}

fn map_ref(row: &rusqlite::Row<'_>) -> rusqlite::Result<MailRefRow> {
    let account: Option<String> = row.get(4)?;
    Ok(MailRefRow {
        service_ref: row.get(0)?,
        kind: row.get(1)?,
        provider: row.get(2)?,
        provider_id: row.get(3)?,
        mailbox_account: account.unwrap_or_default(),
        identity_id: row.get(5)?,
    })
}

fn apply_transition(
    conn: &Connection,
    request_id: &str,
    patch: &OperationPatch,
) -> Result<StoredOperation, AliasterError> {
    let current = fetch_operation(conn, request_id)?.ok_or_else(|| {
        AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
    })?;
    let from = outbox::parse_state(&current.state)?;
    let to = outbox::parse_state(&patch.to_state)?;
    from.transition(to)?;
    let now = touch_now();
    let changed = conn
        .execute(
            "UPDATE operations
             SET state = ?,
                 provider_message_id = COALESCE(?, provider_message_id),
                 provider_thread_id = COALESCE(?, provider_thread_id),
                 service_message_id = COALESCE(?, service_message_id),
                 service_thread_id = COALESCE(?, service_thread_id),
                 error_code = COALESCE(?, error_code),
                 error_class = COALESCE(?, error_class),
                 updated_at = ?
             WHERE request_id = ? AND state = ?",
            rusqlite::params![
                patch.to_state,
                patch.provider_message_id,
                patch.provider_thread_id,
                patch.service_message_id,
                patch.service_thread_id,
                patch.error_code,
                patch.error_class,
                now,
                request_id,
                current.state,
            ],
        )
        .map_err(sql_err)?;
    if changed != 1 {
        return Err(AliasterError::new(
            ErrorCode::InFlight,
            "operation state changed before the transition",
        ));
    }
    fetch_operation(conn, request_id)?
        .ok_or_else(|| AliasterError::new(ErrorCode::OperationNotFound, "operation was not found"))
}

fn upsert_case(conn: &Connection, write: &CaseWrite<'_>) -> Result<(), AliasterError> {
    let now = touch_now();
    let status = write.status.unwrap_or("open");
    conn.execute(
        "INSERT INTO cases (
            case_id, provider, identity, recipient, gmail_thread_id, reverse_alias,
            status, agent, external_ticket, updated_at, simplelogin_contact_id,
            last_message_at, next_action, identity_id
         ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, NULL, ?, NULL, ?, NULL, ?)
         ON CONFLICT(case_id) DO UPDATE SET
            provider = COALESCE(excluded.provider, cases.provider),
            identity = COALESCE(excluded.identity, cases.identity),
            recipient = COALESCE(excluded.recipient, cases.recipient),
            gmail_thread_id = COALESCE(excluded.gmail_thread_id, cases.gmail_thread_id),
            status = COALESCE(excluded.status, cases.status),
            agent = COALESCE(excluded.agent, cases.agent),
            last_message_at = COALESCE(excluded.last_message_at, cases.last_message_at),
            identity_id = COALESCE(excluded.identity_id, cases.identity_id),
            updated_at = excluded.updated_at",
        rusqlite::params![
            write.case_id,
            write.provider,
            write.identity,
            write.recipient,
            write.gmail_thread_id,
            status,
            write.agent,
            now,
            write.gmail_thread_id,
            write.identity_id,
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn consume_quota(
    conn: &Connection,
    agent: &str,
    utc_date: &str,
    limit: u64,
) -> Result<bool, AliasterError> {
    let principal = agent.trim().to_lowercase();
    let day = utc_date.trim();
    if principal.is_empty() || day.is_empty() || limit == 0 {
        return Ok(false);
    }
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let used = quota_used(conn, &principal, day)?;
    if used >= limit {
        return Ok(false);
    }
    let updated = conn
        .execute(
            "UPDATE agent_daily_quota SET used = used + 1
             WHERE agent = ? AND utc_date = ? AND used < ?",
            rusqlite::params![principal, day, limit],
        )
        .map_err(sql_err)?;
    if updated == 1 {
        return Ok(true);
    }
    conn.execute(
        "INSERT INTO agent_daily_quota (agent, utc_date, used) VALUES (?, ?, 1)",
        rusqlite::params![principal, day],
    )
    .map_err(sql_err)?;
    Ok(true)
}

fn ensure_mail_ref(
    conn: &Connection,
    kind: &str,
    provider: &str,
    provider_id: &str,
    mailbox_account: Option<&str>,
    identity_id: Option<&str>,
) -> Result<String, AliasterError> {
    let kind = kind.trim();
    let provider = provider.trim();
    let provider_id = provider_id.trim();
    if kind != "message" && kind != "thread" {
        return Err(AliasterError::new(
            ErrorCode::MailRefError,
            "mail reference kind is invalid",
        ));
    }
    if provider.is_empty() || provider_id.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::MailRefNotFound,
            "provider receipt is required",
        ));
    }
    let account = mailbox_account.unwrap_or("").trim();
    let existing: Option<String> = conn
        .query_row(
            "SELECT service_ref FROM mail_refs
             WHERE kind = ? AND provider = ? AND provider_id = ? AND mailbox_account = ?",
            rusqlite::params![kind, provider, provider_id, account],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql_err)?;
    let service_ref = if let Some(existing) = existing {
        existing
    } else {
        let prefix = if kind == "message" { "mid_" } else { "tid_" };
        let service_ref = mint_ref(
            prefix,
            &format!("{kind}:{provider}:{provider_id}:{account}"),
        );
        let identity = identity_id.map(str::trim).filter(|value| !value.is_empty());
        conn.execute(
            "INSERT INTO mail_refs (
                service_ref, kind, provider, provider_id, mailbox_account, identity_id, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?)",
            rusqlite::params![
                service_ref,
                kind,
                provider,
                provider_id,
                account,
                identity,
                touch_now(),
            ],
        )
        .map_err(sql_err)?;
        service_ref
    };
    if let Some(identity_id) = identity_id.map(str::trim).filter(|value| !value.is_empty()) {
        conn.execute(
            "INSERT OR IGNORE INTO mail_ref_identities (service_ref, identity_id, created_at)
             VALUES (?, ?, ?)",
            rusqlite::params![service_ref, identity_id, touch_now()],
        )
        .map_err(sql_err)?;
    }
    Ok(service_ref)
}

pub fn reply_hops(
    conn: &Connection,
    thread_id: &str,
    case_id: Option<&str>,
) -> Result<Vec<ReplyHop>, AliasterError> {
    let thread_id = thread_id.trim();
    let case_id = case_id.unwrap_or("").trim();
    let mut stmt = conn
        .prepare(
            "SELECT case_id, recipient, reverse_alias
             FROM cases
             WHERE reverse_alias IS NOT NULL
               AND length(trim(reverse_alias)) > 0
               AND (gmail_thread_id = ?1 OR (?2 <> '' AND case_id = ?2))
             ORDER BY updated_at, case_id",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params![thread_id, case_id], |row| {
            let alias: String = row.get(2)?;
            Ok(ReplyHop {
                case_id: row.get(0)?,
                recipient: row.get(1)?,
                reverse_alias: HiddenTransportAddress::new(alias),
            })
        })
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(rows)
}

fn store_reverse_alias(
    conn: &Connection,
    case_id: &str,
    address: &str,
    recipient: &str,
) -> Result<(), AliasterError> {
    let case_id = case_id.trim();
    let address = address.trim();
    let recipient = recipient.trim();
    if case_id.is_empty() || !address.contains('@') {
        return Ok(());
    }
    // The hop and the correspondent stay paired. A reused case takes the
    // recipient this hop was just bound for, including a case that had none.
    conn.execute(
        "UPDATE cases
         SET reverse_alias = ?1,
             recipient = CASE WHEN length(?2) > 0 THEN ?2 ELSE recipient END,
             updated_at = ?3
         WHERE case_id = ?4",
        rusqlite::params![address, recipient, touch_now(), case_id],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn record_transport_address(conn: &Connection, address: &str) -> Result<(), AliasterError> {
    let Some((digest, domain)) = schema::split_reverse_alias(address) else {
        return Ok(());
    };
    let now = touch_now();
    conn.execute(
        "INSERT OR IGNORE INTO transport_addresses (digest, domain, first_seen_at) VALUES (?, ?, ?)",
        rusqlite::params![digest, domain, now],
    )
        .map_err(sql_err)?;
    Ok(())
}

fn upsert_identity_state(
    conn: &Connection,
    identity_id: &str,
    state: &str,
    version: i64,
    linked_identity_id: Option<&str>,
) -> Result<(), AliasterError> {
    conn.execute(
        "INSERT INTO identity_state (identity_id, state, version, linked_identity_id, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(identity_id) DO UPDATE SET
            state = excluded.state,
            version = excluded.version,
            linked_identity_id = excluded.linked_identity_id,
            updated_at = excluded.updated_at",
        rusqlite::params![identity_id, state, version, linked_identity_id, touch_now(),],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn record_identity_event(
    conn: &Connection,
    identity_id: &str,
    event_type: &str,
    from_state: Option<&str>,
    to_state: Option<&str>,
    agent: &str,
    reason: Option<&str>,
) -> Result<(), AliasterError> {
    let identity_id = identity_id.trim();
    let event_type = event_type.trim();
    let agent = agent.trim();
    if identity_id.is_empty() || event_type.is_empty() || agent.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::IdentityError,
            "identity event requires identity_id, event_type, and agent",
        ));
    }
    conn.execute(
        "INSERT INTO identity_events (
            identity_id, event_type, from_state, to_state, agent, reason, affected_bindings, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
        rusqlite::params![
            identity_id,
            event_type,
            from_state,
            to_state,
            agent,
            reason,
            touch_now(),
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn has_event(
    conn: &Connection,
    identity_id: &str,
    event_type: &str,
) -> Result<bool, AliasterError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM identity_events WHERE identity_id = ? AND event_type = ?",
            rusqlite::params![identity_id, event_type],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    Ok(count > 0)
}

fn mint_ref(prefix: &str, material: &str) -> String {
    let n = MINT.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let digest = Sha256::digest(format!("{material}:{n}:{nanos}").as_bytes());
    format!("{prefix}{}", &hex_encode(&digest)[..32])
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let hi = from_hex(chunk[0])?;
        let lo = from_hex(chunk[1])?;
        out[index] = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
