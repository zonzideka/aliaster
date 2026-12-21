//! Row snapshots for the Python golden test.
//!
//! `cases.reverse_alias` is reduced to a SHA-256 digest and domain before it
//! is placed in the JSON document. The plaintext is not retained.

use crate::schema::split_reverse_alias;
use crate::util::sql_err;
use aliaster_core::AliasterError;
use rusqlite::Connection;
use serde_json::{Map, Number, Value};

enum Kind {
    Text,
    Integer,
}

struct Col {
    name: &'static str,
    kind: Kind,
}

pub fn manifest(conn: &Connection) -> Result<Value, AliasterError> {
    let mut root = Map::new();
    root.insert("cases".to_string(), dump_cases(conn)?);
    root.insert(
        "operations".to_string(),
        dump(
            conn,
            "SELECT request_id, case_id, kind, state, identity, identity_id, mailbox,
                    mailbox_account, recipient, source_thread_id, subject, body,
                    outbound_message_id, provider_message_id, provider_thread_id,
                    service_message_id, service_thread_id, policy_decision, error_code,
                    error_class, agent, created_at, updated_at
             FROM operations ORDER BY request_id",
            &[
                text("request_id"),
                text("case_id"),
                text("kind"),
                text("state"),
                text("identity"),
                text("identity_id"),
                text("mailbox"),
                text("mailbox_account"),
                text("recipient"),
                text("source_thread_id"),
                text("subject"),
                text("body"),
                text("outbound_message_id"),
                text("provider_message_id"),
                text("provider_thread_id"),
                text("service_message_id"),
                text("service_thread_id"),
                text("policy_decision"),
                text("error_code"),
                text("error_class"),
                text("agent"),
                text("created_at"),
                text("updated_at"),
            ],
        )?,
    );
    root.insert(
        "case_events".to_string(),
        dump(
            conn,
            "SELECT event_id, case_id, event_type, from_status, to_status, agent, reason, created_at
             FROM case_events ORDER BY event_id",
            &[
                integer("event_id"),
                text("case_id"),
                text("event_type"),
                text("from_status"),
                text("to_status"),
                text("agent"),
                text("reason"),
                text("created_at"),
            ],
        )?,
    );
    root.insert(
        "agent_daily_quota".to_string(),
        dump(
            conn,
            "SELECT agent, utc_date, used FROM agent_daily_quota ORDER BY agent, utc_date",
            &[text("agent"), text("utc_date"), integer("used")],
        )?,
    );
    root.insert(
        "identity_state".to_string(),
        dump(
            conn,
            "SELECT identity_id, state, version, linked_identity_id, updated_at
             FROM identity_state ORDER BY identity_id",
            &[
                text("identity_id"),
                text("state"),
                integer("version"),
                text("linked_identity_id"),
                text("updated_at"),
            ],
        )?,
    );
    root.insert(
        "identity_events".to_string(),
        dump(
            conn,
            "SELECT event_id, identity_id, event_type, from_state, to_state, agent, reason,
                    affected_bindings, created_at
             FROM identity_events ORDER BY event_id",
            &[
                integer("event_id"),
                text("identity_id"),
                text("event_type"),
                text("from_state"),
                text("to_state"),
                text("agent"),
                text("reason"),
                text("affected_bindings"),
                text("created_at"),
            ],
        )?,
    );
    root.insert(
        "identity_records".to_string(),
        dump(
            conn,
            "SELECT identity_id, provision_key, name, alias, mailbox, alias_provider, transport,
                    correspondents, send_mode, bindings, created_at, updated_at
             FROM identity_records ORDER BY identity_id",
            &[
                text("identity_id"),
                text("provision_key"),
                text("name"),
                text("alias"),
                text("mailbox"),
                text("alias_provider"),
                text("transport"),
                text("correspondents"),
                text("send_mode"),
                text("bindings"),
                text("created_at"),
                text("updated_at"),
            ],
        )?,
    );
    root.insert(
        "mail_refs".to_string(),
        dump(
            conn,
            "SELECT service_ref, kind, provider, provider_id, mailbox_account, identity_id, created_at
             FROM mail_refs ORDER BY service_ref",
            &[
                text("service_ref"),
                text("kind"),
                text("provider"),
                text("provider_id"),
                text("mailbox_account"),
                text("identity_id"),
                text("created_at"),
            ],
        )?,
    );
    root.insert(
        "mail_ref_identities".to_string(),
        dump(
            conn,
            "SELECT service_ref, identity_id, created_at
             FROM mail_ref_identities ORDER BY service_ref, identity_id",
            &[text("service_ref"), text("identity_id"), text("created_at")],
        )?,
    );
    root.insert(
        "transport_addresses".to_string(),
        dump(
            conn,
            "SELECT digest, domain, first_seen_at FROM transport_addresses ORDER BY digest",
            &[text("digest"), text("domain"), text("first_seen_at")],
        )?,
    );
    Ok(Value::Object(root))
}

fn dump_cases(conn: &Connection) -> Result<Value, AliasterError> {
    let mut stmt = conn
        .prepare(
            "SELECT case_id, provider, identity, recipient, gmail_thread_id, reverse_alias,
                    status, agent, external_ticket, updated_at, simplelogin_contact_id,
                    last_message_at, next_action, identity_id
             FROM cases ORDER BY case_id",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<String>>(11)?,
                row.get::<_, Option<String>>(12)?,
                row.get::<_, Option<String>>(13)?,
            ))
        })
        .map_err(sql_err)?;
    let mut cases = Vec::new();
    for row in rows {
        let (
            case_id,
            provider,
            identity,
            recipient,
            gmail_thread_id,
            reverse_alias,
            status,
            agent,
            external_ticket,
            updated_at,
            contact_id,
            last_message_at,
            next_action,
            identity_id,
        ) = row.map_err(sql_err)?;
        let (digest, domain) = match reverse_alias.as_deref().and_then(split_reverse_alias) {
            Some((digest, domain)) => (Some(digest), Some(domain)),
            None => (None, None),
        };
        drop(reverse_alias);
        let mut object = Map::new();
        object.insert("agent".to_string(), opt_text(agent));
        object.insert("case_id".to_string(), Value::String(case_id));
        object.insert("external_ticket".to_string(), opt_text(external_ticket));
        object.insert("gmail_thread_id".to_string(), opt_text(gmail_thread_id));
        object.insert("identity".to_string(), opt_text(identity));
        object.insert("identity_id".to_string(), opt_text(identity_id));
        object.insert("last_message_at".to_string(), opt_text(last_message_at));
        object.insert("next_action".to_string(), opt_text(next_action));
        object.insert("provider".to_string(), opt_text(provider));
        object.insert("recipient".to_string(), opt_text(recipient));
        object.insert("reverse_alias_digest".to_string(), opt_text(digest));
        object.insert("reverse_alias_domain".to_string(), opt_text(domain));
        object.insert("simplelogin_contact_id".to_string(), opt_int(contact_id));
        object.insert("status".to_string(), opt_text(status));
        object.insert("updated_at".to_string(), Value::String(updated_at));
        cases.push(Value::Object(object));
    }
    Ok(Value::Array(cases))
}

fn dump(conn: &Connection, sql: &str, cols: &[Col]) -> Result<Value, AliasterError> {
    let mut stmt = conn.prepare(sql).map_err(sql_err)?;
    let mut rows = stmt.query([]).map_err(sql_err)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(sql_err)? {
        let mut object = Map::new();
        for (index, col) in cols.iter().enumerate() {
            let value = match col.kind {
                Kind::Text => opt_text(row.get::<_, Option<String>>(index).map_err(sql_err)?),
                Kind::Integer => opt_int(row.get::<_, Option<i64>>(index).map_err(sql_err)?),
            };
            object.insert(col.name.to_string(), value);
        }
        out.push(Value::Object(object));
    }
    Ok(Value::Array(out))
}

fn text(name: &'static str) -> Col {
    Col {
        name,
        kind: Kind::Text,
    }
}

fn integer(name: &'static str) -> Col {
    Col {
        name,
        kind: Kind::Integer,
    }
}

fn opt_text(value: Option<String>) -> Value {
    match value {
        Some(text) => Value::String(text),
        None => Value::Null,
    }
}

fn opt_int(value: Option<i64>) -> Value {
    match value {
        Some(number) => Value::Number(Number::from(number)),
        None => Value::Null,
    }
}
