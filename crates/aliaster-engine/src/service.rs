//! Four mail operations. Vendor HTTP stays behind `AliasProvider` and `MailTransport`.

use crate::gateway::{
    product_alias_capabilities, recipient_denial, PolicyGateway, OP_REPLY, OP_SEND,
};
use crate::intent::{
    reject_reply_conflict, reject_send_conflict, replay_or_reject_reply, replay_or_reject_send,
    require_thread_provider, thread_for_compare, ReplyIntent, SendIntent,
};
use crate::persist::{
    cached_sent, case_usable, entry_from, new_case_id, outbound_marker, patch_state, policy_json,
    policy_json_via, record_route, record_sent, require_request_id, AgentSendResult,
};
use crate::verify::{effective_gate, GateState};
use crate::workspace::{
    identity_for_compare, load_document, load_states, resolve_identity, utc_today, EngineWorkspace,
};
use aliaster_core::{
    assert_agent_payload, normalize_email, AliasCapability, AliasProvider, AliasterError,
    ErrorCode, HiddenTransportAddress, IdentitiesDocument, Identity, InternalAliasRef,
    MailTransport, RawMessageView, RecipientMode, TransportAddressFilter,
};
use aliaster_store::{CaseStore, CaseWrite, NewOperation, ReplyHop, StoredOperation};
use aliaster_transport_gmail::{filter_search, thread_in_scope};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct SendRequest {
    pub request_id: String,
    pub identity: String,
    pub recipient: String,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub case_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReplyRequest {
    pub request_id: String,
    pub thread_id: String,
    pub identity: Option<String>,
    pub body: Option<String>,
    pub case_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SearchRequest {
    pub query: String,
    pub identity: Option<String>,
    pub max_results: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct GetThreadRequest {
    pub thread_id: String,
    pub identity: Option<String>,
}

pub struct MailService<'a> {
    store: &'a mut CaseStore,
    workspace: &'a EngineWorkspace,
    agent: String,
    transport: &'a dyn MailTransport,
    provider: Option<&'a dyn AliasProvider>,
}

impl<'a> MailService<'a> {
    pub fn new(
        store: &'a mut CaseStore,
        workspace: &'a EngineWorkspace,
        agent: &str,
        transport: &'a dyn MailTransport,
        provider: Option<&'a dyn AliasProvider>,
    ) -> Result<Self, AliasterError> {
        let agent = agent.trim();
        if agent.is_empty() {
            return Err(AliasterError::config("mail requires a trusted principal"));
        }
        Ok(Self {
            store,
            workspace,
            agent: agent.to_string(),
            transport,
            provider,
        })
    }

    /// Production wiring. Callers pass the M2 facades; this crate does not build HTTP clients.
    pub fn from_facades(
        store: &'a mut CaseStore,
        workspace: &'a EngineWorkspace,
        agent: &str,
        transport: &'a aliaster_transport_gmail::GmailTransport,
        provider: &'a aliaster_provider_sl::SimpleLoginProvider,
    ) -> Result<Self, AliasterError> {
        Self::new(store, workspace, agent, transport, Some(provider))
    }

    pub async fn send_mail(
        &mut self,
        request: SendRequest,
    ) -> Result<AgentSendResult, AliasterError> {
        self.ensure_open()?;
        let request_id = require_request_id(&request.request_id)?;
        let document = load_document(self.workspace)?;
        let states = load_states(self.store)?;
        let intent = SendIntent {
            request_id: &request_id,
            agent: &self.agent,
            identity: &request.identity,
            recipient: request.recipient.trim(),
            subject: request.subject.as_deref(),
            body: request.body.as_deref(),
            case_id: request.case_id.as_deref(),
        };
        reject_send_conflict(self.store, &document, &states, &intent)?;
        let begun = self.begin_send(&document, &states, &request, &request_id)?;
        let operation = match begun {
            Admission::Ready(operation) => *operation,
            Admission::Denied(err) => return Err(err),
        };
        self.execute(&document, operation, None).await
    }

    pub async fn reply_thread(
        &mut self,
        request: ReplyRequest,
    ) -> Result<AgentSendResult, AliasterError> {
        self.ensure_open()?;
        let request_id = require_request_id(&request.request_id)?;
        let document = load_document(self.workspace)?;
        let states = load_states(self.store)?;
        let intent = ReplyIntent {
            request_id: &request_id,
            agent: &self.agent,
            identity: request.identity.as_deref(),
            source_thread_id: &request.thread_id,
            body: request.body.as_deref(),
            case_id: request.case_id.as_deref(),
        };
        reject_reply_conflict(self.store, &document, &states, &intent)?;
        // A stored request replays without reading the mailbox again.
        // Allow-all does not consult the recipient decision.
        let selection = if self.store.get_operation(&request_id)?.is_some()
            || document.policy.recipient_mode == RecipientMode::AllowAll
        {
            None
        } else {
            Some(self.reply_selection(&document, &request).await?)
        };
        let begun = self.begin_reply(
            &document,
            &states,
            &request,
            &request_id,
            selection.as_ref(),
        )?;
        let operation = match begun {
            Admission::Ready(operation) => *operation,
            Admission::Denied(err) => return Err(err),
        };
        let authorized = selection.map(|item| item.raw);
        self.execute(&document, operation, authorized).await
    }

    pub async fn search_mail(&mut self, request: SearchRequest) -> Result<Value, AliasterError> {
        self.ensure_open()?;
        let document = load_document(self.workspace)?;
        let states = load_states(self.store)?;
        let identity = read_identity(&document, &states, request.identity.as_deref())?;
        let gateway = PolicyGateway::new(document.policy.clone());
        let decision =
            gateway.authorize_read(&self.agent, Some(&identity), &self.transport.capabilities());
        if !decision.allowed {
            return Err(denied(&decision));
        }
        let known = known_threads(self.store, &identity)?;
        let messages = self.transport.search(&request.query, &identity).await?;
        let visible = filter_search(&messages, &identity.public_alias, &known);
        let limited = match request.max_results {
            Some(limit) => visible.into_iter().take(limit as usize).collect::<Vec<_>>(),
            None => visible,
        };
        let filter = agent_filter(self.store, &document)?;
        let mut results = Vec::new();
        for message in &limited {
            let message_ref = self.service_ref(
                "message",
                &message.provider_message_id,
                identity.id.as_str(),
            )?;
            let thread_ref =
                self.service_ref("thread", &message.provider_thread_id, identity.id.as_str())?;
            results.push(scrub_message(
                message,
                &message_ref,
                &thread_ref,
                &filter,
                None,
            ));
        }
        let payload = json!({
            "identity": identity.name,
            "results": results,
        });
        assert_agent_payload(&payload, &filter)?;
        Ok(payload)
    }

    pub async fn get_thread(&mut self, request: GetThreadRequest) -> Result<Value, AliasterError> {
        self.ensure_open()?;
        let document = load_document(self.workspace)?;
        let states = load_states(self.store)?;
        let provider_thread = require_thread_provider(self.store, &request.thread_id)?;
        let service_thread = request.thread_id.trim().to_string();
        let identity = thread_identity(
            &document,
            &states,
            request.identity.as_deref(),
            self.store,
            &service_thread,
        )?;
        let gateway = PolicyGateway::new(document.policy.clone());
        let decision =
            gateway.authorize_read(&self.agent, Some(&identity), &self.transport.capabilities());
        if !decision.allowed {
            return Err(denied(&decision));
        }
        let view = self
            .transport
            .get_thread(&provider_thread, &identity)
            .await?;
        let known = known_threads(self.store, &identity)?;
        if !thread_in_scope(
            &provider_thread,
            &view.messages,
            &identity.public_alias,
            &known,
        ) {
            return Err(AliasterError::new(
                ErrorCode::GmailAdapterError,
                "thread is not available",
            ));
        }
        let filter = agent_filter(self.store, &document)?;
        let mut messages = Vec::new();
        for message in &view.messages {
            let message_ref = self.service_ref(
                "message",
                &message.provider_message_id,
                identity.id.as_str(),
            )?;
            messages.push(scrub_message(
                message,
                &message_ref,
                &service_thread,
                &filter,
                None,
            ));
        }
        let participants = filter.scrub_participants(&view_participants(&view.messages), None);
        let payload = json!({
            "thread_id": service_thread,
            "identity": identity.name,
            "subject": view.subject.as_deref().and_then(|text| filter.scrub_text(text)),
            "snippet": view.snippet.as_deref().and_then(|text| filter.scrub_text(text)),
            "participants": participants,
            "labels": filter.scrub_labels(&view.labels),
            "messages": messages,
        });
        assert_agent_payload(&payload, &filter)?;
        Ok(payload)
    }

    fn begin_send(
        &mut self,
        document: &IdentitiesDocument,
        states: &BTreeMap<String, String>,
        request: &SendRequest,
        request_id: &str,
    ) -> Result<Admission, AliasterError> {
        let recipient = request.recipient.trim();
        if recipient.is_empty() || !recipient.contains('@') {
            return Err(AliasterError::new(
                ErrorCode::InvalidArguments,
                "recipient must be an email address",
            ));
        }
        if request.identity.trim().is_empty() {
            return Err(AliasterError::new(
                ErrorCode::InvalidArguments,
                "identity is required for send_mail",
            ));
        }
        let intent = SendIntent {
            request_id,
            agent: &self.agent,
            identity: &request.identity,
            recipient,
            subject: request.subject.as_deref(),
            body: request.body.as_deref(),
            case_id: request.case_id.as_deref(),
        };
        let compared = identity_for_compare(document, states, &request.identity)?;
        let alias_caps = alias_caps(self.provider);
        let transport_caps = self.transport.capabilities();
        let agent = self.agent.clone();
        let marker = outbound_marker(request_id)?;
        let subject = request.subject.clone();
        let body = request.body.clone();
        let case_id = request.case_id.clone();
        self.store.immediate(|tx| {
            if let Some(existing) = tx.get_operation(request_id)? {
                replay_or_reject_send(&existing, &intent, &compared)?;
                return Ok(Admission::Ready(Box::new(existing)));
            }
            let identity = resolve_identity(document, states, &request.identity, true)?;
            let case_id = ensure_send_case(tx, &case_id, &identity, &agent, recipient, request_id)?;
            let gateway = PolicyGateway::new(document.policy.clone());
            let decision = gateway.authorize_send(
                &agent,
                recipient,
                Some(&identity),
                &alias_caps,
                &transport_caps,
            );
            let allowed = decision.allowed
                && tx.consume_quota(&agent, &utc_today(), document.policy.quota_for(&agent))?;
            let decision = if decision.allowed && !allowed {
                crate::gateway::GatewayDecision {
                    allowed: false,
                    code: "deny_quota".to_string(),
                    reason: "daily send quota exceeded".to_string(),
                    principal: decision.principal.clone(),
                    operation: decision.operation.clone(),
                    send_mode: decision.send_mode.clone(),
                    identity: decision.identity.clone(),
                }
            } else {
                decision
            };
            let account = mailbox_account(document, &identity.mailbox_selector);
            tx.insert_operation(&NewOperation {
                request_id: request_id.to_string(),
                case_id: case_id.clone(),
                kind: "send_mail".to_string(),
                state: if decision.allowed {
                    "pending"
                } else {
                    "failed"
                }
                .to_string(),
                agent: agent.clone(),
                outbound_message_id: marker,
                identity: Some(identity.name.clone()),
                identity_id: Some(identity.id.as_str().to_string()),
                mailbox: Some(identity.mailbox_selector.clone()),
                mailbox_account: account,
                recipient: Some(recipient.to_string()),
                source_thread_id: None,
                subject: subject.clone(),
                body: body.clone(),
                provider_message_id: None,
                provider_thread_id: None,
                service_message_id: None,
                service_thread_id: None,
                policy_decision: Some(policy_json(
                    decision.allowed,
                    &decision.code,
                    &decision.reason,
                    decision.principal.as_deref(),
                )),
                error_code: if decision.allowed {
                    None
                } else {
                    Some("policy_denied".to_string())
                },
                error_class: if decision.allowed {
                    None
                } else {
                    Some("SendPolicyDenied".to_string())
                },
            })?;
            let stored = tx.get_operation(request_id)?.ok_or_else(not_found)?;
            if !decision.allowed {
                return Ok(Admission::Denied(denied(&decision)));
            }
            Ok(Admission::Ready(Box::new(stored)))
        })
    }

    fn begin_reply(
        &mut self,
        document: &IdentitiesDocument,
        states: &BTreeMap<String, String>,
        request: &ReplyRequest,
        request_id: &str,
        selection: Option<&ReplySelection>,
    ) -> Result<Admission, AliasterError> {
        let existing = self.store.get_operation(request_id)?;
        let thread_id = if existing.is_some() {
            thread_for_compare(self.store, &request.thread_id)?
        } else {
            Some(require_thread_provider(self.store, &request.thread_id)?)
        };
        let intent = ReplyIntent {
            request_id,
            agent: &self.agent,
            identity: request.identity.as_deref(),
            source_thread_id: &request.thread_id,
            body: request.body.as_deref(),
            case_id: request.case_id.as_deref(),
        };
        let compared = match request
            .identity
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(raw) => identity_for_compare(document, states, raw)?,
            None => String::new(),
        };
        let alias_caps = alias_caps(self.provider);
        let transport_caps = self.transport.capabilities();
        let agent = self.agent.clone();
        let marker = outbound_marker(request_id)?;
        let body = request.body.clone();
        let case_request = request.case_id.clone();
        let explicit_identity = request.identity.clone();
        let counterpart = selection.map(|item| item.counterpart.clone());
        let reply_via = selection.map(|item| item.via);
        self.store.immediate(|tx| {
            if let Some(existing) = tx.get_operation(request_id)? {
                replay_or_reject_reply(&existing, &intent, &compared, thread_id.as_deref())?;
                return Ok(Admission::Ready(Box::new(existing)));
            }
            let provider_thread = thread_id.clone().ok_or_else(|| {
                AliasterError::new(ErrorCode::MailRefNotFound, "mail reference was not found")
            })?;
            let identity = infer_reply_identity(
                document,
                states,
                explicit_identity.as_deref(),
                case_request.as_deref(),
                tx,
            )?;
            let gateway = PolicyGateway::new(document.policy.clone());
            let mut decision = gateway.authorize_reply(
                &agent,
                Some(&identity),
                &alias_caps,
                &transport_caps,
                counterpart.as_deref(),
            );
            // A recipient miss is not an outbox row and does not consume quota.
            if !decision.allowed && recipient_denial(&decision.code) {
                return Ok(Admission::Denied(denied(&decision)));
            }
            let (case_id, case_recipient) = ensure_reply_case(
                tx,
                case_request.as_deref(),
                &identity,
                &agent,
                &provider_thread,
                request_id,
            )?;
            // The authorized correspondent, not the case's previous recipient.
            let recipient = match counterpart
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(address) => Some(address.to_string()),
                None => case_recipient,
            };
            if decision.allowed
                && !tx.consume_quota(&agent, &utc_today(), document.policy.quota_for(&agent))?
            {
                decision.allowed = false;
                decision.code = "deny_quota".to_string();
                decision.reason = "daily send quota exceeded".to_string();
            }
            let account = mailbox_account(document, &identity.mailbox_selector);
            tx.insert_operation(&NewOperation {
                request_id: request_id.to_string(),
                case_id,
                kind: "reply_thread".to_string(),
                state: if decision.allowed {
                    "pending"
                } else {
                    "failed"
                }
                .to_string(),
                agent: agent.clone(),
                outbound_message_id: marker,
                identity: Some(identity.name.clone()),
                identity_id: Some(identity.id.as_str().to_string()),
                mailbox: Some(identity.mailbox_selector.clone()),
                mailbox_account: account,
                recipient,
                source_thread_id: Some(provider_thread),
                subject: None,
                body,
                provider_message_id: None,
                provider_thread_id: None,
                service_message_id: None,
                service_thread_id: None,
                policy_decision: Some(policy_json_via(
                    decision.allowed,
                    &decision.code,
                    &decision.reason,
                    decision.principal.as_deref(),
                    reply_via,
                )),
                error_code: if decision.allowed {
                    None
                } else {
                    Some("policy_denied".to_string())
                },
                error_class: if decision.allowed {
                    None
                } else {
                    Some("SendPolicyDenied".to_string())
                },
            })?;
            if !decision.allowed {
                return Ok(Admission::Denied(denied(&decision)));
            }
            Ok(Admission::Ready(Box::new(
                tx.get_operation(request_id)?.ok_or_else(not_found)?,
            )))
        })
    }

    async fn execute(
        &mut self,
        document: &IdentitiesDocument,
        operation: StoredOperation,
        authorized_reply_to: Option<HiddenTransportAddress>,
    ) -> Result<AgentSendResult, AliasterError> {
        let filter = agent_filter(self.store, document)?;
        match operation.state.as_str() {
            "sent" => return cached_sent(&operation, &filter),
            "reconcile_required" => {
                return Err(AliasterError::new(
                    ErrorCode::ReconcileRequired,
                    "reconcile is required before another send",
                ));
            }
            "failed" => {
                return Err(AliasterError::new(
                    ErrorCode::InvalidOperationState,
                    "cannot transition operation failed → sending",
                ));
            }
            "preparing" | "sending" => {
                return Err(AliasterError::new(
                    ErrorCode::InFlight,
                    format!("operation is in flight ({})", operation.state),
                ));
            }
            _ => {}
        }
        self.recheck_pending(document, &operation)?;
        if operation.kind == "send_mail" && self.provider.is_none() {
            return Err(AliasterError::config(
                "AliasProvider session is required for mail.send_mail",
            ));
        }
        claim_pending(self.store, &operation.request_id)?;
        let claimed = self
            .store
            .get_operation(&operation.request_id)?
            .ok_or_else(not_found)?;
        submit_claimed(
            self.store,
            document,
            self.transport,
            self.provider,
            claimed,
            authorized_reply_to,
        )
        .await
    }

    fn recheck_pending(
        &mut self,
        document: &IdentitiesDocument,
        operation: &StoredOperation,
    ) -> Result<(), AliasterError> {
        let Some(name) = operation.identity.as_deref() else {
            return Ok(());
        };
        let states = load_states(self.store)?;
        let identity = match resolve_identity(document, &states, name, true) {
            Ok(identity) => identity,
            Err(err) if err.code == ErrorCode::IdentityUnusable && operation.state == "pending" => {
                patch_state(
                    self.store,
                    &operation.request_id,
                    "failed",
                    Some("identity_unusable"),
                    Some("IdentityUnusableError"),
                )?;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let operation_name = if operation.kind == "send_mail" {
            OP_SEND
        } else {
            OP_REPLY
        };
        let decision = PolicyGateway::new(document.policy.clone()).assert_identity_policy(
            operation_name,
            Some(&identity),
            &alias_caps(self.provider),
            &self.transport.capabilities(),
        );
        if !decision.allowed && operation.state == "pending" {
            patch_state(
                self.store,
                &operation.request_id,
                "failed",
                Some("policy_denied"),
                Some("SendPolicyDenied"),
            )?;
            return Err(denied(&decision));
        }
        if !decision.allowed {
            return Err(denied(&decision));
        }
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), AliasterError> {
        if effective_gate(self.store, self.workspace)? != GateState::VerifiedOpen {
            Err(AliasterError::new(
                ErrorCode::TemplateGateClosed,
                "template workspace gate is closed",
            ))
        } else {
            Ok(())
        }
    }

    fn service_ref(
        &mut self,
        kind: &str,
        provider_id: &str,
        identity_id: &str,
    ) -> Result<String, AliasterError> {
        let driver = self.transport.driver().to_string();
        let kind = kind.to_string();
        let provider_id = provider_id.to_string();
        let identity_id = identity_id.to_string();
        self.store.immediate(|tx| {
            tx.ensure_mail_ref(&kind, &driver, &provider_id, Some(""), Some(&identity_id))
        })
    }

    async fn reply_selection(
        &mut self,
        document: &IdentitiesDocument,
        request: &ReplyRequest,
    ) -> Result<ReplySelection, AliasterError> {
        let provider_thread = require_thread_provider(self.store, &request.thread_id)?;
        let case_id = request.case_id.as_deref();
        let hops = self.store.reply_hops(&provider_thread, case_id)?;
        let stored =
            preferred_hop(&hops, case_id).map(|hop| hop.reverse_alias.expose().to_string());
        let filter = agent_filter(self.store, document)?;
        let address = self
            .transport
            .reply_address(&provider_thread, stored.as_deref())
            .await?;
        let via = if hops.iter().any(|hop| {
            normalize_email(hop.reverse_alias.expose()).as_deref()
                == normalize_email(address.expose()).as_deref()
        }) {
            "hop"
        } else {
            "address"
        };
        let counterpart = counterpart_for(address.expose(), &hops, &filter).unwrap_or_default();
        Ok(ReplySelection {
            raw: address,
            counterpart,
            via,
        })
    }
}

struct ReplySelection {
    raw: HiddenTransportAddress,
    counterpart: String,
    via: &'static str,
}

pub(crate) async fn submit_claimed(
    store: &mut CaseStore,
    document: &IdentitiesDocument,
    transport: &dyn MailTransport,
    provider: Option<&dyn AliasProvider>,
    operation: StoredOperation,
    authorized_reply_to: Option<HiddenTransportAddress>,
) -> Result<AgentSendResult, AliasterError> {
    let (transport_to, authorized_reply_to) = if operation.kind == "send_mail" {
        match prepare_send_transport(store, document, provider, &operation).await {
            Ok(address) => (Some(address), None),
            Err(err) => {
                let class = if err.code == ErrorCode::IdentityUnusable {
                    "IdentityUnusableError"
                } else {
                    "IdentityConfigError"
                };
                let code = if err.code == ErrorCode::IdentityUnusable {
                    "identity_unusable"
                } else {
                    "provider_error"
                };
                patch_state(
                    store,
                    &operation.request_id,
                    "failed",
                    Some(code),
                    Some(class),
                )?;
                return Err(err);
            }
        }
    } else {
        let pinned = match authorized_reply_to {
            Some(address) => Some(address),
            None => match pinned_reply_to(store, &operation) {
                Ok(address) => address,
                Err(err) => {
                    patch_state(
                        store,
                        &operation.request_id,
                        "failed",
                        Some("provider_error"),
                        Some("InternalError"),
                    )?;
                    return Err(err);
                }
            },
        };
        if pinned.is_some() {
            (None, pinned)
        } else {
            match stored_reply_hop(store, &operation) {
                Ok(address) => (address, None),
                Err(err) => {
                    patch_state(
                        store,
                        &operation.request_id,
                        "failed",
                        Some("provider_error"),
                        Some("InternalError"),
                    )?;
                    return Err(err);
                }
            }
        }
    };
    deliver(
        store,
        document,
        transport,
        operation,
        transport_to,
        authorized_reply_to,
    )
    .await
}

pub(crate) async fn prepare_send_transport(
    store: &mut CaseStore,
    document: &IdentitiesDocument,
    provider: Option<&dyn AliasProvider>,
    operation: &StoredOperation,
) -> Result<HiddenTransportAddress, AliasterError> {
    let Some(provider) = provider else {
        return Err(AliasterError::config(
            "AliasProvider session is required for mail.send_mail",
        ));
    };
    let states = load_states(store)?;
    let name = operation.identity.as_deref().unwrap_or("");
    let identity = resolve_identity(document, &states, name, true)?;
    let recipient = operation.recipient.clone().unwrap_or_default();
    let alias = InternalAliasRef {
        public_address: identity.public_alias.clone(),
        provider_alias_id: identity.bindings.alias_id.clone(),
        provider_selector: identity.alias_provider_selector.clone(),
    };
    let route = provider.bind_correspondent(&alias, &recipient).await?;
    let address = route.transport_address.expose().trim().to_string();
    if !address.contains('@') {
        return Err(AliasterError::config(
            "send_mail could not establish an outbound transport address",
        ));
    }
    record_route(store, &operation.case_id, &address, &recipient)?;
    Ok(HiddenTransportAddress::new(address))
}

pub(crate) async fn deliver(
    store: &mut CaseStore,
    document: &IdentitiesDocument,
    transport: &dyn MailTransport,
    operation: StoredOperation,
    transport_to: Option<HiddenTransportAddress>,
    authorized_reply_to: Option<HiddenTransportAddress>,
) -> Result<AgentSendResult, AliasterError> {
    let entry = match entry_from(&operation, transport_to, authorized_reply_to) {
        Ok(entry) => entry,
        Err(err) => {
            patch_state(
                store,
                &operation.request_id,
                "failed",
                Some("provider_error"),
                Some("InternalError"),
            )?;
            return Err(err);
        }
    };
    let receipt = match operation.kind.as_str() {
        "reply_thread" => transport.reply(&entry).await,
        _ => transport.send(&entry).await,
    };
    let filter = agent_filter(store, document)?;
    match receipt {
        Ok(receipt) => record_sent(store, &operation, &receipt, transport.driver(), &filter),
        Err(err) if err.code == ErrorCode::AmbiguousProviderResult => {
            patch_state(
                store,
                &operation.request_id,
                "reconcile_required",
                Some("ambiguous_provider_result"),
                Some("AmbiguousProviderResult"),
            )?;
            Err(AliasterError::new(
                ErrorCode::ReconcileRequired,
                "reconcile is required before another send",
            ))
        }
        Err(err) => {
            patch_state(
                store,
                &operation.request_id,
                "failed",
                Some("provider_error"),
                Some(err.code.as_str()),
            )?;
            Err(err)
        }
    }
}

fn claim_pending(store: &mut CaseStore, request_id: &str) -> Result<(), AliasterError> {
    if store
        .claim_operation(request_id, "pending", "preparing")?
        .is_none()
    {
        return Err(in_flight(store, request_id)?);
    }
    if store
        .claim_operation(request_id, "preparing", "sending")?
        .is_none()
    {
        return Err(in_flight(store, request_id)?);
    }
    Ok(())
}

fn in_flight(store: &CaseStore, request_id: &str) -> Result<AliasterError, AliasterError> {
    let state = store
        .operation_state(request_id)?
        .unwrap_or_else(|| "unknown".to_string());
    Ok(AliasterError::new(
        ErrorCode::InFlight,
        format!("operation is in flight ({state})"),
    ))
}

fn ensure_send_case(
    tx: &aliaster_store::StoreWrite<'_>,
    requested: &Option<String>,
    identity: &Identity,
    agent: &str,
    recipient: &str,
    request_id: &str,
) -> Result<String, AliasterError> {
    if let Some(case_id) = requested
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let case = tx
            .get_case(case_id)?
            .ok_or_else(|| AliasterError::new(ErrorCode::CaseNotFound, "case was not found"))?;
        if !case_usable(&case.status) {
            return Err(AliasterError::new(
                ErrorCode::CaseNotUsable,
                "case is not usable",
            ));
        }
        tx.upsert_case(&CaseWrite {
            case_id,
            identity: Some(&identity.name),
            identity_id: Some(identity.id.as_str()),
            recipient: None,
            status: None,
            agent: Some(agent),
            gmail_thread_id: None,
            provider: None,
        })?;
        return Ok(case_id.to_string());
    }
    let case_id = new_case_id(request_id);
    tx.upsert_case(&CaseWrite {
        case_id: &case_id,
        identity: Some(&identity.name),
        identity_id: Some(identity.id.as_str()),
        recipient: Some(recipient),
        status: Some("open"),
        agent: Some(agent),
        gmail_thread_id: None,
        provider: Some("simplelogin"),
    })?;
    Ok(case_id)
}

fn ensure_reply_case(
    tx: &aliaster_store::StoreWrite<'_>,
    requested: Option<&str>,
    identity: &Identity,
    agent: &str,
    provider_thread: &str,
    request_id: &str,
) -> Result<(String, Option<String>), AliasterError> {
    if let Some(case_id) = requested.map(str::trim).filter(|value| !value.is_empty()) {
        let case = tx
            .get_case(case_id)?
            .ok_or_else(|| AliasterError::new(ErrorCode::CaseNotFound, "case was not found"))?;
        if !case_usable(&case.status) {
            return Err(AliasterError::new(
                ErrorCode::CaseNotUsable,
                "case is not usable",
            ));
        }
        tx.upsert_case(&CaseWrite {
            case_id,
            identity: Some(&identity.name),
            identity_id: Some(identity.id.as_str()),
            recipient: None,
            status: None,
            agent: Some(agent),
            gmail_thread_id: Some(provider_thread),
            provider: None,
        })?;
        return Ok((case_id.to_string(), case.recipient));
    }
    let case_id = new_case_id(request_id);
    tx.upsert_case(&CaseWrite {
        case_id: &case_id,
        identity: Some(&identity.name),
        identity_id: Some(identity.id.as_str()),
        recipient: None,
        status: Some("open"),
        agent: Some(agent),
        gmail_thread_id: Some(provider_thread),
        provider: Some("gmail"),
    })?;
    Ok((case_id, None))
}

fn infer_reply_identity(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    explicit: Option<&str>,
    case_id: Option<&str>,
    tx: &aliaster_store::StoreWrite<'_>,
) -> Result<Identity, AliasterError> {
    if let Some(raw) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return resolve_identity(document, states, raw, true);
    }
    if let Some(case_id) = case_id.map(str::trim).filter(|value| !value.is_empty()) {
        if let Some(case) = tx.get_case(case_id)? {
            if let Some(name) = case.identity.as_deref() {
                return resolve_identity(document, states, name, true);
            }
        }
    }
    let usable = usable_identities(document, states);
    if usable.len() == 1 {
        return Ok(usable.into_iter().next().expect("one identity"));
    }
    Err(AliasterError::config("reply identity is required"))
}

fn read_identity(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    explicit: Option<&str>,
) -> Result<Identity, AliasterError> {
    if let Some(raw) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return resolve_identity(document, states, raw, true);
    }
    let usable = usable_identities(document, states);
    if usable.len() == 1 {
        return Ok(usable.into_iter().next().expect("one identity"));
    }
    Err(AliasterError::new(
        ErrorCode::IdentityConfigError,
        "identity is required when more than one identity shares a mailbox",
    ))
}

fn thread_identity(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    explicit: Option<&str>,
    store: &CaseStore,
    service_thread: &str,
) -> Result<Identity, AliasterError> {
    if let Some(raw) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return resolve_identity(document, states, raw, true);
    }
    if let Ok(row) = store.resolve_ref(service_thread) {
        if let Some(identity_id) = row.identity_id.as_deref() {
            if let Some(identity) = document
                .identities
                .iter()
                .find(|identity| identity.id.as_str() == identity_id)
            {
                return resolve_identity(document, states, &identity.name, true);
            }
        }
    }
    read_identity(document, states, None)
}

fn usable_identities(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
) -> Vec<Identity> {
    document
        .identities
        .iter()
        .filter_map(|identity| resolve_identity(document, states, &identity.name, true).ok())
        .collect()
}

fn alias_caps(provider: Option<&dyn AliasProvider>) -> BTreeSet<AliasCapability> {
    provider
        .map(|provider| provider.capabilities())
        .unwrap_or_else(product_alias_capabilities)
}

fn mailbox_account(document: &IdentitiesDocument, selector: &str) -> Option<String> {
    document
        .mailboxes
        .get(selector)
        .and_then(|mailbox| mailbox.account.clone())
}

fn known_threads(
    store: &CaseStore,
    identity: &Identity,
) -> Result<BTreeSet<String>, AliasterError> {
    Ok(store
        .known_provider_threads(identity.id.as_str())?
        .into_iter()
        .collect())
}

fn agent_filter(
    store: &CaseStore,
    document: &IdentitiesDocument,
) -> Result<TransportAddressFilter, AliasterError> {
    let mut domains = store.transport_domains()?;
    for identity in &document.identities {
        if let Some((_, domain)) = identity.public_alias.rsplit_once('@') {
            domains.push(domain.to_ascii_lowercase());
        }
    }
    let digests = store.transport_digests()?;
    let aliases = document
        .identities
        .iter()
        .map(|identity| identity.public_alias.clone());
    Ok(TransportAddressFilter::new(domains, digests, aliases))
}

fn scrub_message(
    message: &RawMessageView,
    message_ref: &str,
    thread_ref: &str,
    filter: &TransportAddressFilter,
    recipient: Option<&str>,
) -> Value {
    json!({
        "message_id": message_ref,
        "thread_id": thread_ref,
        "subject": message.subject.as_deref().and_then(|text| filter.scrub_text(text)),
        "snippet": message.snippet.as_deref().and_then(|text| filter.scrub_text(text)),
        "participants": filter.scrub_participants(&message.raw_participants, recipient),
        "labels": filter.scrub_labels(&message.labels),
    })
}

fn view_participants(messages: &[RawMessageView]) -> Vec<String> {
    let mut participants = Vec::new();
    for message in messages {
        for participant in &message.raw_participants {
            if !participants
                .iter()
                .any(|existing: &String| existing == participant)
            {
                participants.push(participant.clone());
            }
        }
    }
    participants
}

pub(crate) fn stored_reply_hop(
    store: &CaseStore,
    operation: &StoredOperation,
) -> Result<Option<HiddenTransportAddress>, AliasterError> {
    let thread = operation.source_thread_id.as_deref().unwrap_or("");
    let hops = store.reply_hops(thread, Some(operation.case_id.as_str()))?;
    Ok(preferred_hop(&hops, Some(operation.case_id.as_str())).map(|hop| hop.reverse_alias.clone()))
}

fn preferred_hop<'a>(hops: &'a [ReplyHop], case_id: Option<&str>) -> Option<&'a ReplyHop> {
    if let Some(case_id) = case_id.map(str::trim).filter(|value| !value.is_empty()) {
        if let Some(hop) = hops.iter().find(|hop| hop.case_id == case_id) {
            return Some(hop);
        }
    }
    hops.first()
}

/// Address authorized for this reply, recovered without reading the mailbox.
///
/// `reply_via: hop` uses the stored reverse-alias hop only while that hop's
/// case recipient is still the operation's authorized correspondent. A later
/// send that replaces the hop fails closed instead of delivering the old
/// reply to the new correspondent. `reply_via: address` uses the operation
/// recipient. A missing target fails closed. Rows with no marker keep the
/// allow-all selection.
pub(crate) fn pinned_reply_to(
    store: &CaseStore,
    operation: &StoredOperation,
) -> Result<Option<HiddenTransportAddress>, AliasterError> {
    match reply_via_marker(operation.policy_decision.as_deref()) {
        Some("hop") => {
            let thread = operation.source_thread_id.as_deref().unwrap_or("");
            let hops = store.reply_hops(thread, Some(operation.case_id.as_str()))?;
            let Some(hop) = preferred_hop(&hops, Some(operation.case_id.as_str())) else {
                return Err(AliasterError::new(
                    ErrorCode::GmailAdapterError,
                    "gmail reply failed",
                ));
            };
            let bound = normalize_email(hop.recipient.as_deref().unwrap_or("")).unwrap_or_default();
            let expected =
                normalize_email(operation.recipient.as_deref().unwrap_or("")).unwrap_or_default();
            if bound.is_empty() || expected.is_empty() || bound != expected {
                return Err(AliasterError::new(
                    ErrorCode::PolicyDenied,
                    "deny_allowlist: recipient is not allowlisted",
                ));
            }
            Ok(Some(hop.reverse_alias.clone()))
        }
        Some("address") => {
            let address = operation.recipient.as_deref().unwrap_or("").trim();
            if address.contains('@') {
                Ok(Some(HiddenTransportAddress::new(address)))
            } else {
                Err(AliasterError::new(
                    ErrorCode::GmailAdapterError,
                    "gmail reply failed",
                ))
            }
        }
        _ => Ok(None),
    }
}

fn reply_via_marker(policy_decision: Option<&str>) -> Option<&str> {
    let value: Value = serde_json::from_str(policy_decision?).ok()?;
    match value.get("reply_via").and_then(Value::as_str) {
        Some("hop") => Some("hop"),
        Some("address") => Some("address"),
        _ => None,
    }
}

/// Map the transport reply address to the real counterpart.
///
/// A stored reverse-alias hop resolves to that case's recipient. Any other
/// addr-spec is already the counterpart. A hop with no recipient, and any
/// transport address that is not one of those hops, does not fall back to
/// the hop plaintext.
fn counterpart_for(
    address: &str,
    hops: &[ReplyHop],
    filter: &TransportAddressFilter,
) -> Option<String> {
    let target = normalize_email(address)?;
    if let Some(hop) = hops
        .iter()
        .find(|hop| normalize_email(hop.reverse_alias.expose()).as_deref() == Some(target.as_str()))
    {
        return hop.recipient.as_deref().and_then(normalize_email);
    }
    if filter.is_transport_address(&target) {
        return None;
    }
    Some(target)
}

fn denied(decision: &crate::gateway::GatewayDecision) -> AliasterError {
    AliasterError::new(
        ErrorCode::PolicyDenied,
        format!("{}: {}", decision.code, decision.reason),
    )
}

fn not_found() -> AliasterError {
    AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
}

enum Admission {
    Ready(Box<StoredOperation>),
    Denied(AliasterError),
}
