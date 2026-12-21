//! Outbox state changes and the attempt-versioned CAS predicates from
//! `src/aliaster/outbox_ops.py`.
//!
//! A reconcile miss is inserted only while `operations.state` is still
//! `reconcile_required` and the `outbox_resubmit` count for that
//! `request_id` is unchanged. Consuming the miss records a resubmit and
//! claims `sending` in the same statement sequence, so one miss cannot be
//! claimed twice.

use crate::schema::touch_now;
use crate::util::sql_err;
use aliaster_core::{AliasterError, ErrorCode, OperationState};
use rusqlite::{Connection, Transaction};

pub const EVENT_RECONCILE_UNFOUND: &str = "outbox_reconcile_unfound";
pub const EVENT_RESUBMIT: &str = "outbox_resubmit";

const ATTEMPT_PREDICATE: &str = "
    op.request_id = ?
    AND op.state = 'reconcile_required'
    AND (
        SELECT COUNT(*)
        FROM case_events AS ev
        WHERE ev.case_id = op.case_id
          AND ev.event_type = ?
          AND CASE
                WHEN instr(COALESCE(ev.reason, ''), char(10)) = 0
                THEN COALESCE(ev.reason, '')
                ELSE substr(ev.reason, 1, instr(ev.reason, char(10)) - 1)
              END = ?
    ) = ?
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOperation {
    pub request_id: String,
    pub case_id: String,
    pub kind: String,
    pub state: String,
    pub agent: String,
    pub outbound_message_id: String,
    pub identity: Option<String>,
    pub identity_id: Option<String>,
    pub mailbox: Option<String>,
    pub mailbox_account: Option<String>,
    pub recipient: Option<String>,
    pub source_thread_id: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub provider_message_id: Option<String>,
    pub provider_thread_id: Option<String>,
    pub service_message_id: Option<String>,
    pub service_thread_id: Option<String>,
    pub policy_decision: Option<String>,
    pub error_code: Option<String>,
    pub error_class: Option<String>,
}

pub fn insert_operation(conn: &Connection, op: &NewOperation) -> Result<(), AliasterError> {
    let now = touch_now();
    conn.execute(
        "INSERT INTO operations (
            request_id, case_id, kind, state, identity, identity_id, mailbox,
            mailbox_account, recipient, source_thread_id, subject, body,
            outbound_message_id, provider_message_id, provider_thread_id,
            service_message_id, service_thread_id,
            policy_decision, error_code, error_class, agent,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rusqlite::params![
            op.request_id,
            op.case_id,
            op.kind,
            op.state,
            op.identity,
            op.identity_id,
            op.mailbox,
            op.mailbox_account,
            op.recipient,
            op.source_thread_id,
            op.subject,
            op.body,
            op.outbound_message_id,
            op.provider_message_id,
            op.provider_thread_id,
            op.service_message_id,
            op.service_thread_id,
            op.policy_decision,
            op.error_code,
            op.error_class,
            op.agent,
            now,
            now,
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

pub fn operation_state(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<String>, AliasterError> {
    match conn.query_row(
        "SELECT state FROM operations WHERE request_id = ?",
        rusqlite::params![request_id],
        |row| row.get::<_, String>(0),
    ) {
        Ok(state) => Ok(Some(state)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(err) => Err(sql_err(err)),
    }
}

pub fn operation_case_id(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<String>, AliasterError> {
    match conn.query_row(
        "SELECT case_id FROM operations WHERE request_id = ?",
        rusqlite::params![request_id],
        |row| row.get::<_, String>(0),
    ) {
        Ok(case_id) => Ok(Some(case_id)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(err) => Err(sql_err(err)),
    }
}

pub fn claim_operation(
    conn: &Connection,
    request_id: &str,
    from_state: &str,
    to_state: &str,
) -> Result<Option<String>, AliasterError> {
    let from = parse_state(from_state)?;
    let to = parse_state(to_state)?;
    from.transition(to)?;
    let now = touch_now();
    let changed = conn
        .execute(
            "UPDATE operations SET state = ?, updated_at = ? WHERE request_id = ? AND state = ?",
            rusqlite::params![to_state, now, request_id, from_state],
        )
        .map_err(sql_err)?;
    if changed == 1 {
        Ok(Some(to_state.to_string()))
    } else {
        Ok(None)
    }
}

pub fn transition_operation(
    conn: &Connection,
    request_id: &str,
    to_state: &str,
) -> Result<(), AliasterError> {
    let current = operation_state(conn, request_id)?.ok_or_else(|| {
        AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
    })?;
    let from = parse_state(&current)?;
    let to = parse_state(to_state)?;
    from.transition(to)?;
    let now = touch_now();
    let changed = conn
        .execute(
            "UPDATE operations SET state = ?, updated_at = ? WHERE request_id = ? AND state = ?",
            rusqlite::params![to_state, now, request_id, current],
        )
        .map_err(sql_err)?;
    if changed != 1 {
        return Err(AliasterError::new(
            ErrorCode::InFlight,
            "operation state changed before the transition",
        ));
    }
    Ok(())
}

pub fn record_case_event(
    conn: &Connection,
    case_id: &str,
    event_type: &str,
    agent: &str,
    from_status: Option<&str>,
    to_status: Option<&str>,
    reason: Option<&str>,
) -> Result<(), AliasterError> {
    let case_id = case_id.trim();
    let event_type = event_type.trim();
    let agent = agent.trim();
    if case_id.is_empty() || event_type.is_empty() || agent.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::CaseStatusError,
            "case_id, event_type, and agent are required",
        ));
    }
    conn.execute(
        "INSERT INTO case_events (
            case_id, event_type, from_status, to_status, agent, reason, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        rusqlite::params![
            case_id,
            event_type,
            from_status,
            to_status,
            agent,
            reason,
            touch_now(),
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

pub fn attempt_version(
    conn: &Connection,
    case_id: &str,
    request_id: &str,
) -> Result<i64, AliasterError> {
    let request_line = format!("request_id={request_id}");
    let mut stmt = conn
        .prepare(
            "SELECT reason FROM case_events WHERE case_id = ? AND event_type = ? ORDER BY event_id",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params![case_id, EVENT_RESUBMIT], |row| {
            row.get::<_, Option<String>>(0)
        })
        .map_err(sql_err)?;
    let mut version = 0_i64;
    for reason in rows {
        let reason = reason.map_err(sql_err)?.unwrap_or_default();
        if reason.split('\n').next().unwrap_or("") == request_line {
            version += 1;
        }
    }
    Ok(version)
}

pub fn record_unfound(
    tx: &Transaction<'_>,
    request_id: &str,
    attempt: i64,
    actor: &str,
) -> Result<(), AliasterError> {
    let case_id = operation_case_id(tx, request_id)?.ok_or_else(|| {
        AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
    })?;
    let reason = format!("request_id={request_id}\nattempt={attempt}\nmarker not found");
    let now = touch_now();
    let request_line = format!("request_id={request_id}");
    let sql = format!(
        "INSERT INTO case_events (
            case_id, event_type, from_status, to_status, agent, reason, created_at
        )
        SELECT op.case_id, ?, 'reconcile_required', 'reconcile_required', ?, ?, ?
        FROM operations AS op
        WHERE {ATTEMPT_PREDICATE}"
    );
    let changed = tx
        .execute(
            &sql,
            rusqlite::params![
                EVENT_RECONCILE_UNFOUND,
                actor,
                reason,
                now,
                request_id,
                EVENT_RESUBMIT,
                request_line,
                attempt,
            ],
        )
        .map_err(sql_err)?;
    if changed != 1 {
        return Err(AliasterError::new(
            ErrorCode::OutboxAttemptChanged,
            "reconcile search is stale; the send attempt changed",
        ));
    }
    let _ = case_id;
    Ok(())
}

pub fn has_matching_unfound(
    conn: &Connection,
    case_id: &str,
    request_id: &str,
) -> Result<bool, AliasterError> {
    let attempt = attempt_version(conn, case_id, request_id)?;
    let request_line = format!("request_id={request_id}");
    let attempt_line = format!("attempt={attempt}");
    let mut stmt = conn
        .prepare(
            "SELECT reason FROM case_events WHERE case_id = ? AND event_type = ? ORDER BY event_id",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params![case_id, EVENT_RECONCILE_UNFOUND], |row| {
            row.get::<_, Option<String>>(0)
        })
        .map_err(sql_err)?;
    for reason in rows {
        let reason = reason.map_err(sql_err)?.unwrap_or_default();
        let mut lines = reason.split('\n');
        let first = lines.next().unwrap_or("");
        let second = lines.next().unwrap_or("");
        if first == request_line && second == attempt_line {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn consume_unfound_and_claim(
    tx: &Transaction<'_>,
    request_id: &str,
    actor: &str,
    reason: &str,
) -> Result<(), AliasterError> {
    let state = operation_state(tx, request_id)?.ok_or_else(|| {
        AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
    })?;
    if state != "reconcile_required" {
        return Err(AliasterError::new(
            ErrorCode::OutboxState,
            format!("resubmit only accepts reconcile_required (state={state})"),
        ));
    }
    let case_id = operation_case_id(tx, request_id)?.unwrap_or_default();
    if !has_matching_unfound(tx, &case_id, request_id)? {
        return Err(AliasterError::new(
            ErrorCode::OutboxReconcileRequired,
            "resubmit requires a prior reconcile that did not find the outbound marker",
        ));
    }
    let audit = format!("request_id={request_id}\n{reason}");
    record_case_event(
        tx,
        &case_id,
        EVENT_RESUBMIT,
        actor,
        Some("reconcile_required"),
        Some("sending"),
        Some(&audit),
    )?;
    match claim_operation(tx, request_id, "reconcile_required", "sending")? {
        Some(_) => Ok(()),
        None => Err(AliasterError::new(
            ErrorCode::InFlight,
            "operation claim lost",
        )),
    }
}

/// True when the pre-search attempt is still the finished `reconcile_required` attempt.
///
/// The update is a compare-and-swap: zero rows means a resubmit already
/// consumed the attempt or the row left `reconcile_required`.
pub fn finished_attempt_holds(
    tx: &Transaction<'_>,
    request_id: &str,
    attempt: i64,
) -> Result<bool, AliasterError> {
    let request_line = format!("request_id={request_id}");
    let sql = format!(
        "UPDATE operations AS op SET state = 'reconcile_required' WHERE {ATTEMPT_PREDICATE}"
    );
    let changed = tx
        .execute(
            &sql,
            rusqlite::params![request_id, EVENT_RESUBMIT, request_line, attempt],
        )
        .map_err(sql_err)?;
    Ok(changed == 1)
}

pub fn parse_state(raw: &str) -> Result<OperationState, AliasterError> {
    match raw {
        "pending" => Ok(OperationState::Pending),
        "preparing" => Ok(OperationState::Preparing),
        "sending" => Ok(OperationState::Sending),
        "sent" => Ok(OperationState::Sent),
        "failed" => Ok(OperationState::Failed),
        "reconcile_required" => Ok(OperationState::ReconcileRequired),
        _ => Err(AliasterError::new(
            ErrorCode::OutboxState,
            "unknown outbox state",
        )),
    }
}
