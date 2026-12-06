//! Host-runtime Exec tasks. Conversations authorize calls; they never own tasks.
//! Task IDs, cursor/unknown state and terminal results survive Gateway reconnects.
pub(crate) mod operations;
use crate::host::coordinator::{HostAuthority, HostCoordinator};
use crate::host::protocol::wire::*;
use crate::providers::codex::ProcessAction;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use styx_contracts::{capability::CapabilityId, error::ErrorCategory, identity::*, operation::*};
use styx_core::operations::OwnerLease;
use tokio::sync::Mutex as AsyncMutex;
const SPEC_LIMIT: usize = 128 * 1024;
const MAX_YIELD_TIME_MS: u32 = 60_000;
const MAX_RETAINED_COMPLETED_TASKS: usize = 50;
const BYTES_PER_OUTPUT_TOKEN: usize = 4;
const MAX_OUTPUT_BYTES_CAP: usize = 64 * 1024;
const MAX_EXITED_DRAIN_BYTES: usize = 2 * 1024 * 1024;

fn token_budget_to_bytes(max_output_tokens: usize) -> usize {
    max_output_tokens
        .saturating_mul(BYTES_PER_OUTPUT_TOKEN)
        .clamp(1, MAX_OUTPUT_BYTES_CAP)
}

fn floor_char_boundary_idx(s: &str, max: usize) -> usize {
    let mut i = max.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn tail_utf8_slice(bytes: &[u8], max_bytes: usize) -> &str {
    let mut start = bytes.len().saturating_sub(max_bytes);
    while start < bytes.len() && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    while start < bytes.len() {
        if let Ok(s) = std::str::from_utf8(&bytes[start..]) {
            return s;
        }
        start += 1;
    }
    ""
}

fn format_head_tail(head: &str, tail: &str, total_bytes: usize, max_bytes: usize) -> String {
    if max_bytes < 160 {
        let end = floor_char_boundary_idx(head, max_bytes);
        return head[..end].to_owned();
    }
    let marker_reserve = 96.min(max_bytes / 2);
    let content_budget = max_bytes.saturating_sub(marker_reserve);
    let head_budget = (content_budget * 35) / 100;
    let tail_budget = content_budget.saturating_sub(head_budget);
    let head_end = floor_char_boundary_idx(head, head_budget);
    let head_slice = &head[..head_end];
    let tail_slice = tail_utf8_slice(tail.as_bytes(), tail_budget);
    let kept = head_slice.len().saturating_add(tail_slice.len());
    let omitted = total_bytes.saturating_sub(kept);
    if omitted == 0 {
        return head_slice.to_owned();
    }
    format!(
        "{head_slice}\n...[truncated {omitted} bytes of {total_bytes} total output]...\n{tail_slice}"
    )
}

#[derive(Default)]
pub(crate) struct State {
    sessions: Mutex<BTreeMap<u64, Arc<AsyncMutex<Resource>>>>,
    completed_order: Mutex<VecDeque<u64>>,
    binding: Mutex<Option<Binding>>,
}
#[derive(Clone)]
struct Binding {
    lease: OwnerLease,
    reference: OwnerRef,
    revision: u64,
    generation: HostGeneration,
}
impl Binding {
    fn owner_ref(&self) -> OwnerRef {
        self.reference.clone()
    }
    fn grant_revision(&self) -> u64 {
        self.revision
    }
    fn host_generation(&self) -> &HostGeneration {
        &self.generation
    }
}
struct Resource {
    binding: Binding,
    target: Option<ResourceTarget>,
    start_unknown: bool,
    input_unknown: bool,
    cursor_unknown: bool,
    pending_action: Option<ActionRef>,
    start_refusal: Option<HostFailure>,
    completed: Option<Value>,
    stop_action: Option<ActionRef>,
    stop_unknown: bool,
    stop_requested: bool,
}
struct PollArgs {
    session_id: u64,
    chars: Option<String>,
    max_output_tokens: Option<usize>,
    yield_time_ms: Option<u32>,
}
pub(crate) struct Engine<'a> {
    pub(crate) port: operations::ExecPort<'a>,
}
fn error(value: Value) -> ExecTaskResult {
    ExecTaskResult {
        value,
        is_error: true,
    }
}
fn failure(code: &str, session: Option<u64>, uncertain: bool) -> ExecTaskResult {
    let busy = !uncertain && matches!(code, "busy" | "capacity" | "capacity_busy");
    let mut value = json!({"error":if busy {"capacity_busy"} else {code}, "uncertain": uncertain});
    if busy {
        value["retryable"] = json!(true);
    }
    if let Some(id) = session {
        value["session_id"] = json!(id);
    }
    error(value)
}
/// Facts from an explicit authenticated Host reply. Never constructed from a
/// generic Relay error, missing reply, timeout, ACK, or public arguments.
#[derive(Clone, Copy)]
struct HostFailure {
    category: styx_contracts::error::ErrorCategory,
    certainty: styx_contracts::error::ExecutionCertainty,
    cursor_may_be_consumed: bool,
}
impl HostFailure {
    fn from_exchange(reply: &Result<Reply, ()>) -> Option<Self> {
        match reply {
            Ok(Reply::Error {
                category,
                certainty,
                cursor_may_be_consumed,
            }) => Some(Self {
                category: *category,
                certainty: *certainty,
                cursor_may_be_consumed: *cursor_may_be_consumed,
            }),
            _ => None,
        }
    }
    fn result(self, session: u64) -> ExecTaskResult {
        let category = serde_json::to_value(self.category).expect("fixed error enum");
        let busy = self.category == styx_contracts::error::ErrorCategory::Busy
            && self.certainty == styx_contracts::error::ExecutionCertainty::NotDispatched
            && !self.cursor_may_be_consumed;
        let code = if busy {
            "capacity_busy".to_owned()
        } else {
            category
                .as_str()
                .expect("fixed error name")
                .to_ascii_lowercase()
        };
        error(json!({
            "error":code,"category":category,"execution_certainty":self.certainty,
            "cursor_may_be_consumed":self.cursor_may_be_consumed,
            "uncertain":self.certainty == styx_contracts::error::ExecutionCertainty::Unknown || self.cursor_may_be_consumed,
            "session_id":session,"retryable":busy,
        }))
    }
    fn mutation_result(self, uncertain: &mut bool, session: u64) -> ExecTaskResult {
        // Only this explicit Host proof clears action ambiguity. In particular,
        // Completed without a WriteAccepted/resource snapshot is not synthesized
        // into a successful action or a usable process resource.
        if self.certainty == styx_contracts::error::ExecutionCertainty::NotDispatched {
            *uncertain = false;
        }
        self.result(session)
    }
    fn read_result(self, cursor_unknown: &mut bool, session: u64) -> ExecTaskResult {
        // The caller checked the cursor was known, then poisoned it before I/O.
        // A typed proof that this read did not consume it safely clears only
        // that temporary poison. Missing/generic replies never enter here.
        *cursor_unknown = self.cursor_may_be_consumed;
        self.result(session)
    }
}

fn success(value: Value) -> ExecTaskResult {
    ExecTaskResult {
        value,
        is_error: false,
    }
}

impl Engine<'_> {
    pub(crate) async fn handle(&self, command: ExecTaskCommand) -> ExecTaskResult {
        match command {
            ExecTaskCommand::Run {
                spec,
                max_output_tokens,
                yield_time_ms,
            } => {
                if spec.get().len() > SPEC_LIMIT
                    || !(1..=10_000).contains(&max_output_tokens)
                    || yield_time_ms > MAX_YIELD_TIME_MS
                {
                    return failure("invalid_arguments", None, false);
                }
                self.execute(spec, max_output_tokens, yield_time_ms).await
            }
            ExecTaskCommand::Poll {
                session_id,
                chars,
                max_output_tokens,
                yield_time_ms,
            } => {
                if !(1..=10_000).contains(&max_output_tokens)
                    || yield_time_ms > MAX_YIELD_TIME_MS
                    || chars.len() > 65536
                {
                    return failure("invalid_arguments", None, false);
                }
                self.write(PollArgs {
                    session_id,
                    chars: Some(chars),
                    max_output_tokens: Some(max_output_tokens),
                    yield_time_ms: Some(yield_time_ms),
                })
                .await
            }
            ExecTaskCommand::List => self.list().await,
            ExecTaskCommand::Stop { session_id } => self.stop(session_id).await,
        }
    }
    async fn exchange(&self, binding: &Binding, call: Call) -> Result<Reply, ()> {
        Ok(self.port.exec_operation(&binding.lease, call).await)
    }
    fn lookup(&self, id: u64) -> Result<Arc<AsyncMutex<Resource>>, &'static str> {
        self.port
            .coordinator
            .exec_tasks()
            .sessions
            .lock()
            .expect("Host tasks")
            .get(&id)
            .cloned()
            .ok_or("unknown_session")
    }
    fn reserve(&self) -> Result<(u64, Arc<AsyncMutex<Resource>>), &'static str> {
        let mut binding = self
            .port
            .coordinator
            .exec_tasks()
            .binding
            .lock()
            .expect("Host task owner");
        if binding.is_none() {
            let reference = OwnerRef {
                owner_id: format!("host-exec-{}", uuid::Uuid::new_v4().simple())
                    .try_into()
                    .expect("UUID owner"),
                owner_epoch: uuid::Uuid::new_v4()
                    .to_string()
                    .try_into()
                    .expect("UUID epoch"),
            };
            let lease = self
                .port
                .authority
                .register_verified_owner(reference.owner_id.clone(), reference.owner_epoch.clone())
                .map_err(|_| "capacity")?;
            *binding = Some(Binding {
                lease,
                reference,
                revision: self.port.coordinator.grant_revision(),
                generation: self.port.coordinator.bootstrap_identity().1.clone(),
            });
        }
        let mut sessions = self
            .port
            .coordinator
            .exec_tasks()
            .sessions
            .lock()
            .expect("Host tasks");
        let id = loop {
            let id = (uuid::Uuid::new_v4().as_u128() & ((1u128 << 48) - 1)) as u64;
            if id != 0 && !sessions.contains_key(&id) {
                break id;
            }
        };
        let resource = Arc::new(AsyncMutex::new(Resource {
            binding: binding.as_ref().expect("Host owner").clone(),
            target: None,
            start_unknown: true,
            input_unknown: false,
            cursor_unknown: false,
            pending_action: None,
            start_refusal: None,
            completed: None,
            stop_action: None,
            stop_unknown: false,
            stop_requested: false,
        }));
        sessions.insert(id, resource.clone());
        Ok((id, resource))
    }
    async fn list(&self) -> ExecTaskResult {
        let sessions: Vec<_> = self
            .port
            .coordinator
            .exec_tasks()
            .sessions
            .lock()
            .expect("Host tasks")
            .iter()
            .map(|(id, r)| (*id, r.clone()))
            .collect();
        let mut tasks = Vec::new();
        for (id, cell) in sessions {
            let Ok(r) = cell.try_lock() else {
                tasks.push(json!({"session_id":id,"status":"busy"}));
                continue;
            };
            let (status, exit_code) = if let Some(completed) = r.completed.as_ref() {
                ("completed", completed.get("exit_code").cloned())
            } else if r.start_unknown || r.input_unknown || r.cursor_unknown || r.stop_unknown {
                ("unknown", None)
            } else if let Some(code) = r.target.as_ref().and_then(|target| {
                self.port
                    .coordinator
                    .observed_exec_exit(&r.binding.lease, &target.operation_id)
            }) {
                ("completed", Some(json!(code)))
            } else {
                ("pending", None)
            };
            tasks.push(json!({"session_id":id,"status":status,"exit_code":exit_code}));
        }
        success(json!({"tasks":tasks}))
    }
    async fn inspect_stop(&self, r: &mut Resource) {
        let Some(original) = &r.stop_action else {
            return;
        };
        let action = ActionRef {
            operation_id: original.operation_id.clone(),
            payload_digest: original.payload_digest,
        };
        let reply = self
            .exchange(
                &r.binding,
                Call::InspectAction {
                    owner: r.binding.owner_ref(),
                    action,
                },
            )
            .await;
        if let Ok(Reply::Action {
            snapshot,
            acknowledgment: Some(ActionAcknowledgmentDto::TerminateRequested { .. }),
            ..
        }) = reply
            && snapshot.state == OperationState::Succeeded
            && snapshot.target == r.target
            && r.stop_action.as_ref().is_some_and(|a| {
                a.operation_id == snapshot.operation_id
                    && a.payload_digest == snapshot.payload_digest
            })
        {
            r.stop_unknown = false;
            r.stop_requested = true;
        }
    }
    async fn stop(&self, id: u64) -> ExecTaskResult {
        let cell = match self.lookup(id) {
            Ok(r) => r,
            Err(e) => return failure(e, None, false),
        };
        let mut r = cell.lock().await;
        if let Some(result) = &r.completed {
            return success(result.clone());
        }
        if r.stop_unknown {
            self.inspect_stop(&mut r).await;
        }
        if r.stop_unknown {
            return failure("outcome_unknown", Some(id), true);
        }
        if !r.stop_requested {
            let Some(target) = r.target.clone() else {
                return failure("outcome_unknown", Some(id), true);
            };
            let action = serde_json::value::to_raw_value(&ProcessAction::Terminate {})
                .expect("terminate payload");
            // Retain ambiguity before any await, including cancellation of the
            // caller. Repeated stop calls inspect this action, never redispatch.
            r.stop_unknown = true;
            let prepared = self
                .exchange(
                    &r.binding,
                    Call::PrepareAction {
                        owner: r.binding.owner_ref(),
                        target: target.clone(),
                        grant_revision: r.binding.grant_revision(),
                        timeout_ms: 5000,
                        action,
                    },
                )
                .await;
            let action = match prepared {
                Ok(Reply::Prepared { snapshot }) if snapshot.target == Some(target) => ActionRef {
                    operation_id: snapshot.operation_id,
                    payload_digest: snapshot.payload_digest,
                },
                other => {
                    return match HostFailure::from_exchange(&other) {
                        Some(e) => e.mutation_result(&mut r.stop_unknown, id),
                        None => failure("outcome_unknown", Some(id), true),
                    };
                }
            };
            r.stop_action = Some(ActionRef {
                operation_id: action.operation_id.clone(),
                payload_digest: action.payload_digest,
            });
            let reply = self
                .exchange(
                    &r.binding,
                    Call::DispatchAction {
                        owner: r.binding.owner_ref(),
                        action,
                    },
                )
                .await;
            if let Some(error) = HostFailure::from_exchange(&reply) {
                return error.mutation_result(&mut r.stop_unknown, id);
            }
            self.inspect_stop(&mut r).await;
            if r.stop_unknown {
                return failure("outcome_unknown", Some(id), true);
            }
        }
        self.read(
            id,
            &mut r,
            token_budget_to_bytes(10_000),
            100,
            Instant::now(),
        )
        .await
    }
    async fn execute(
        &self,
        spec: Box<serde_json::value::RawValue>,
        max_output_tokens: usize,
        yield_time_ms: u32,
    ) -> ExecTaskResult {
        let began = Instant::now();
        let (id, cell) = match self.reserve() {
            Ok(value) => value,
            Err(error) => return failure(error, None, false),
        };
        let mut r = cell.lock().await;
        let call = Call::PrepareStart {
            owner: r.binding.owner_ref(),
            grant_revision: r.binding.grant_revision(),
            timeout_ms: 5_000,
            spec,
        };
        let snapshot = match self.exchange(&r.binding, call).await {
            Ok(Reply::Prepared { snapshot }) => snapshot,
            Ok(Reply::Error {
                category,
                certainty,
                cursor_may_be_consumed,
            }) => {
                let error = HostFailure {
                    category,
                    certainty,
                    cursor_may_be_consumed,
                };
                if certainty == styx_contracts::error::ExecutionCertainty::NotDispatched {
                    r.start_refusal = Some(error);
                }
                if certainty == styx_contracts::error::ExecutionCertainty::NotDispatched {
                    self.port
                        .coordinator
                        .exec_tasks()
                        .sessions
                        .lock()
                        .expect("Host tasks")
                        .remove(&id);
                }
                return error.mutation_result(&mut r.start_unknown, id);
            }
            _ => return failure("outcome_unknown", Some(id), true),
        };
        if snapshot.target.is_some()
            || snapshot.operation_id.host_generation != *r.binding.host_generation()
        {
            return failure("outcome_unknown", Some(id), true);
        }
        let target = ResourceTarget {
            operation_id: snapshot.operation_id,
            payload_digest: snapshot.payload_digest,
        };
        r.target = Some(target.clone());
        match self
            .exchange(
                &r.binding,
                Call::DispatchStart {
                    owner: r.binding.owner_ref(),
                    target,
                },
            )
            .await
        {
            Ok(Reply::Start { snapshot, .. })
                if r.target.as_ref().is_some_and(|t| {
                    t.operation_id == snapshot.operation_id
                        && t.payload_digest == snapshot.payload_digest
                }) && snapshot.target.is_none()
                    && snapshot.state != OperationState::Unknown
                    && snapshot.liveness != ExecutionLiveness::NotStarted =>
            {
                r.start_unknown = false
            }
            Ok(Reply::Error {
                category,
                certainty,
                cursor_may_be_consumed,
            }) => {
                let error = HostFailure {
                    category,
                    certainty,
                    cursor_may_be_consumed,
                };
                if certainty == styx_contracts::error::ExecutionCertainty::NotDispatched {
                    r.start_refusal = Some(error);
                }
                if certainty == styx_contracts::error::ExecutionCertainty::NotDispatched {
                    self.port
                        .coordinator
                        .exec_tasks()
                        .sessions
                        .lock()
                        .expect("Host tasks")
                        .remove(&id);
                }
                return error.mutation_result(&mut r.start_unknown, id);
            }
            _ => return failure("outcome_unknown", Some(id), true),
        }
        self.read(
            id,
            &mut r,
            token_budget_to_bytes(max_output_tokens),
            yield_time_ms,
            began,
        )
        .await
    }
    async fn write(&self, args: PollArgs) -> ExecTaskResult {
        let began = Instant::now();
        let cell = match self.lookup(args.session_id) {
            Ok(r) => r,
            Err(e) => return failure(e, None, false),
        };
        let mut r = cell.lock().await;
        if let Some(result) = &r.completed {
            return if args.chars.as_ref().is_some_and(|s| !s.is_empty()) {
                failure("task_completed", Some(args.session_id), false)
            } else {
                success(result.clone())
            };
        }
        if let Some(error) = r.start_refusal {
            return error.result(args.session_id);
        }
        let Some(target) = r.target.clone() else {
            return failure("outcome_unknown", Some(args.session_id), true);
        };
        let chars = args.chars.unwrap_or_default();
        if !chars.is_empty() {
            if r.start_unknown || r.input_unknown || r.cursor_unknown || r.stop_unknown {
                return failure("outcome_unknown", Some(args.session_id), true);
            }
            let action = match serde_json::value::to_raw_value(
                &crate::providers::codex::ProcessAction::WriteStdin {
                    input_base64: STANDARD.encode(chars.as_bytes()),
                },
            ) {
                Ok(a) => a,
                Err(_) => return failure("invalid_arguments", Some(args.session_id), false),
            };
            // Set before any await that can lose an action response. Never send
            // the same input again after ambiguity.
            r.input_unknown = true;
            let prepared = self
                .exchange(
                    &r.binding,
                    Call::PrepareAction {
                        owner: r.binding.owner_ref(),
                        target,
                        grant_revision: r.binding.grant_revision(),
                        timeout_ms: 5_000,
                        action,
                    },
                )
                .await;
            let action = match prepared {
                Ok(Reply::Prepared { snapshot }) if snapshot.target == r.target => ActionRef {
                    operation_id: snapshot.operation_id,
                    payload_digest: snapshot.payload_digest,
                },
                Ok(Reply::Error {
                    category,
                    certainty,
                    cursor_may_be_consumed,
                }) => {
                    return HostFailure {
                        category,
                        certainty,
                        cursor_may_be_consumed,
                    }
                    .mutation_result(&mut r.input_unknown, args.session_id);
                }
                _ => return failure("outcome_unknown", Some(args.session_id), true),
            };
            r.pending_action = Some(ActionRef {
                operation_id: action.operation_id.clone(),
                payload_digest: action.payload_digest,
            });
            match self
                .exchange(
                    &r.binding,
                    Call::DispatchAction {
                        owner: r.binding.owner_ref(),
                        action,
                    },
                )
                .await
            {
                Ok(Reply::Action {
                    acknowledgment: Some(ActionAcknowledgmentDto::WriteAccepted),
                    snapshot,
                    ..
                }) if snapshot.state == OperationState::Succeeded
                    && snapshot.target == r.target
                    && r.pending_action.as_ref().is_some_and(|a| {
                        a.operation_id == snapshot.operation_id
                            && a.payload_digest == snapshot.payload_digest
                    }) =>
                {
                    r.input_unknown = false;
                    r.pending_action = None;
                }
                Ok(Reply::Error {
                    category,
                    certainty,
                    cursor_may_be_consumed,
                }) => {
                    return HostFailure {
                        category,
                        certainty,
                        cursor_may_be_consumed,
                    }
                    .mutation_result(&mut r.input_unknown, args.session_id);
                }
                _ => return failure("outcome_unknown", Some(args.session_id), true),
            }
        } else if r.start_unknown {
            // Inspection is not a second dispatch. Unknown history stays sticky.
            let inspected = self
                .exchange(
                    &r.binding,
                    Call::InspectStart {
                        owner: r.binding.owner_ref(),
                        target: target.clone(),
                    },
                )
                .await;
            if let Some(error) = HostFailure::from_exchange(&inspected) {
                return error.result(args.session_id);
            }
            if let Ok(Reply::Inspected { snapshot }) = inspected
                && snapshot.operation_id == target.operation_id
                && snapshot.payload_digest == target.payload_digest
                && snapshot.state != OperationState::Unknown
                && matches!(
                    snapshot.liveness,
                    ExecutionLiveness::Running | ExecutionLiveness::Exited
                )
            {
                r.start_unknown = false;
            }
        }
        if chars.is_empty()
            && r.input_unknown
            && let Some(original) = r.pending_action.as_ref()
        {
            let action = ActionRef {
                operation_id: original.operation_id.clone(),
                payload_digest: original.payload_digest,
            };
            let inspected = self
                .exchange(
                    &r.binding,
                    Call::InspectAction {
                        owner: r.binding.owner_ref(),
                        action,
                    },
                )
                .await;
            if let Some(error) = HostFailure::from_exchange(&inspected) {
                return error.result(args.session_id);
            }
            if let Ok(Reply::Action {
                snapshot,
                acknowledgment: Some(ActionAcknowledgmentDto::WriteAccepted),
                ..
            }) = inspected
                && snapshot.state == OperationState::Succeeded
                && snapshot.target == r.target
                && r.pending_action.as_ref().is_some_and(|a| {
                    a.operation_id == snapshot.operation_id
                        && a.payload_digest == snapshot.payload_digest
                })
            {
                r.input_unknown = false;
                r.pending_action = None;
            }
        }

        self.read(
            args.session_id,
            &mut r,
            token_budget_to_bytes(args.max_output_tokens.unwrap_or(10_000)),
            args.yield_time_ms
                .unwrap_or(if chars.is_empty() { 10_000 } else { 250 }),
            began,
        )
        .await
    }
    fn record_completed(&self, id: u64) {
        let evicted = {
            let mut order = self
                .port
                .coordinator
                .exec_tasks()
                .completed_order
                .lock()
                .expect("Host completed task order");
            order.push_back(id);
            let mut candidates = Vec::new();
            while order.len() > MAX_RETAINED_COMPLETED_TASKS {
                if let Some(old_id) = order.pop_front() {
                    candidates.push(old_id);
                }
            }
            candidates
        };
        if evicted.is_empty() {
            return;
        }
        let exec_tasks = self.port.coordinator.exec_tasks();
        for old_id in evicted {
            if old_id == id {
                continue;
            }
            let cell = exec_tasks
                .sessions
                .lock()
                .expect("Host tasks")
                .get(&old_id)
                .cloned();
            if let Some(cell) = cell
                && cell.try_lock().is_ok_and(|g| g.completed.is_some())
            {
                exec_tasks
                    .sessions
                    .lock()
                    .expect("Host tasks")
                    .remove(&old_id);
            }
        }
    }
    async fn read(
        &self,
        id: u64,
        r: &mut Resource,
        max_bytes: usize,
        wait_ms: u32,
        began: Instant,
    ) -> ExecTaskResult {
        if r.stop_unknown {
            self.inspect_stop(r).await;
        }
        if r.cursor_unknown {
            return failure("read_cursor_unknown", Some(id), true);
        }
        let Some(target) = r.target.clone() else {
            return failure("outcome_unknown", Some(id), true);
        };
        let deadline = began + Duration::from_millis(u64::from(wait_ms));
        let mut accumulated = String::new();
        loop {
            let remaining_bytes = max_bytes.saturating_sub(accumulated.len());
            if remaining_bytes == 0 {
                return success(json!({
                    "wall_time_seconds": began.elapsed().as_secs_f64(),
                    "output": accumulated,
                    "session_id": id
                }));
            }
            let slice_wait_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(100) as u32;
            let slice_started = Instant::now();
            // Current decoded cursor cannot resume. Conservatively poison before
            // await; only a complete typed read clears the delivery uncertainty.
            r.cursor_unknown = true;
            let reply = self
                .exchange(
                    &r.binding,
                    Call::Read {
                        owner: r.binding.owner_ref(),
                        target: target.clone(),
                        grant_revision: r.binding.grant_revision(),
                        timeout_ms: 5_000,
                        max_bytes: remaining_bytes.min(16_384) as u32,
                        wait_ms: slice_wait_ms,
                    },
                )
                .await;
            let (chunks, liveness, drain, exit) = match reply {
                Ok(Reply::Read {
                    chunks,
                    liveness,
                    output_drain,
                    exit_code,
                    ..
                }) => (chunks, liveness, output_drain, exit_code),
                Ok(Reply::Error {
                    category,
                    certainty,
                    cursor_may_be_consumed,
                }) => {
                    let mut res = HostFailure {
                        category,
                        certainty,
                        cursor_may_be_consumed,
                    }
                    .read_result(&mut r.cursor_unknown, id);
                    if !accumulated.is_empty() {
                        res.value["output"] = json!(accumulated);
                    }
                    return res;
                }
                _ => {
                    let mut res = failure("read_cursor_unknown", Some(id), true);
                    if !accumulated.is_empty() {
                        res.value["output"] = json!(accumulated);
                    }
                    return res;
                }
            };
            let slice_output: String = chunks.into_iter().map(|c| c.text).collect();
            if slice_output.len() > remaining_bytes.saturating_mul(4).saturating_add(4) {
                let mut res = failure("read_cursor_unknown", Some(id), true);
                if !accumulated.is_empty() {
                    res.value["output"] = json!(accumulated);
                }
                return res;
            }
            r.cursor_unknown = false;
            accumulated.push_str(&slice_output);
            if r.start_unknown
                || r.input_unknown
                || r.stop_unknown
                || liveness == ExecutionLiveness::Unknown
                || (drain == OutputDrain::Drained && liveness != ExecutionLiveness::Exited)
            {
                let mut result = json!({"error":"outcome_unknown","uncertain":true,"session_id":id,"output":accumulated});
                if let Some(code) = exit {
                    result["observed_exit_code"] = json!(code);
                }
                return error(result);
            }
            if liveness == ExecutionLiveness::Exited && drain == OutputDrain::Drained {
                let Some(code) = exit else {
                    let mut res = failure("outcome_unknown", Some(id), true);
                    if !accumulated.is_empty() {
                        res.value["output"] = json!(accumulated);
                    }
                    return res;
                };
                let mut result =
                    json!({"wall_time_seconds":began.elapsed().as_secs_f64(),"output":accumulated});
                result["exit_code"] = json!(code);
                let newly_completed = r.completed.is_none();
                r.completed = Some(result.clone());
                if newly_completed {
                    self.record_completed(id);
                }
                return success(result);
            }
            let now = Instant::now();
            if accumulated.len() >= max_bytes
                && (liveness == ExecutionLiveness::Exited || now < deadline)
                && !r.start_unknown
                && !r.input_unknown
                && !r.stop_unknown
            {
                return self
                    .drain_bounded_head_tail(
                        id,
                        r,
                        &target,
                        &accumulated,
                        max_bytes,
                        deadline,
                        liveness,
                        began,
                    )
                    .await;
            }
            if now >= deadline || accumulated.len() >= max_bytes {
                return success(json!({
                    "wall_time_seconds": began.elapsed().as_secs_f64(),
                    "output": accumulated,
                    "session_id": id
                }));
            }
            if slice_output.is_empty()
                && slice_wait_ms > 0
                && slice_started.elapsed() < Duration::from_millis(10)
            {
                tokio::time::sleep(
                    Duration::from_millis(10).min(deadline.saturating_duration_since(now)),
                )
                .await;
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn drain_bounded_head_tail(
        &self,
        id: u64,
        r: &mut Resource,
        target: &ResourceTarget,
        initial_output: &str,
        max_bytes: usize,
        deadline: Instant,
        initial_liveness: ExecutionLiveness,
        began: Instant,
    ) -> ExecTaskResult {
        let marker_reserve = if max_bytes < 160 {
            0
        } else {
            96.min(max_bytes / 2)
        };
        let content_budget = max_bytes.saturating_sub(marker_reserve);
        let head_budget = if max_bytes < 160 {
            content_budget
        } else {
            (content_budget * 35) / 100
        };
        let tail_budget = content_budget.saturating_sub(head_budget);
        let head_end = floor_char_boundary_idx(initial_output, head_budget);
        let head = initial_output[..head_end].to_owned();
        let tail_retain = tail_budget.saturating_add(128);
        let mut tail_buf: VecDeque<u8> = VecDeque::with_capacity(tail_retain);
        let remainder = &initial_output.as_bytes()[head_end..];
        let skip = remainder.len().saturating_sub(tail_retain);
        tail_buf.extend(&remainder[skip..]);
        let mut total_bytes = initial_output.len();
        let mut cur_liveness = initial_liveness;

        while total_bytes < MAX_EXITED_DRAIN_BYTES {
            let now = Instant::now();
            if cur_liveness != ExecutionLiveness::Exited && now >= deadline {
                break;
            }
            let slice_wait_ms = if cur_liveness == ExecutionLiveness::Exited {
                0
            } else {
                deadline.saturating_duration_since(now).as_millis().min(100) as u32
            };
            let slice_started = Instant::now();
            r.cursor_unknown = true;
            let reply = self
                .exchange(
                    &r.binding,
                    Call::Read {
                        owner: r.binding.owner_ref(),
                        target: target.clone(),
                        grant_revision: r.binding.grant_revision(),
                        timeout_ms: 5_000,
                        max_bytes: 16_384,
                        wait_ms: slice_wait_ms,
                    },
                )
                .await;
            let (chunks, liveness, drain, exit) = match reply {
                Ok(Reply::Read {
                    chunks,
                    liveness,
                    output_drain,
                    exit_code,
                    ..
                }) => (chunks, liveness, output_drain, exit_code),
                Ok(Reply::Error {
                    category,
                    certainty,
                    cursor_may_be_consumed,
                }) => {
                    let mut res = HostFailure {
                        category,
                        certainty,
                        cursor_may_be_consumed,
                    }
                    .read_result(&mut r.cursor_unknown, id);
                    if !head.is_empty() {
                        res.value["output"] = json!(head);
                    }
                    return res;
                }
                _ => {
                    let mut res = failure("read_cursor_unknown", Some(id), true);
                    if !head.is_empty() {
                        res.value["output"] = json!(head);
                    }
                    return res;
                }
            };
            let slice_output: String = chunks.into_iter().map(|c| c.text).collect();
            if slice_output.len() > 16_384 * 4 + 4 {
                let mut res = failure("read_cursor_unknown", Some(id), true);
                if !head.is_empty() {
                    res.value["output"] = json!(head);
                }
                return res;
            }
            r.cursor_unknown = false;
            cur_liveness = liveness;
            total_bytes = total_bytes.saturating_add(slice_output.len());
            if tail_retain > 0 && !slice_output.is_empty() {
                let slice_bytes = slice_output.as_bytes();
                if slice_bytes.len() >= tail_retain {
                    tail_buf.clear();
                    tail_buf.extend(&slice_bytes[slice_bytes.len() - tail_retain..]);
                } else {
                    tail_buf.extend(slice_bytes);
                    while tail_buf.len() > tail_retain {
                        tail_buf.pop_front();
                    }
                }
            }
            if r.start_unknown
                || r.input_unknown
                || r.stop_unknown
                || liveness == ExecutionLiveness::Unknown
                || (drain == OutputDrain::Drained && liveness != ExecutionLiveness::Exited)
            {
                let tail_cont = tail_buf.make_contiguous();
                let formatted = format_head_tail(
                    &head,
                    tail_utf8_slice(tail_cont, tail_budget),
                    total_bytes,
                    max_bytes,
                );
                let mut result = json!({
                    "error": "outcome_unknown",
                    "uncertain": true,
                    "session_id": id,
                    "output": formatted,
                });
                if let Some(code) = exit {
                    result["observed_exit_code"] = json!(code);
                }
                return error(result);
            }
            if liveness == ExecutionLiveness::Exited && drain == OutputDrain::Drained {
                let tail_cont = tail_buf.make_contiguous();
                let formatted = format_head_tail(
                    &head,
                    tail_utf8_slice(tail_cont, tail_budget),
                    total_bytes,
                    max_bytes,
                );
                let Some(code) = exit else {
                    let mut res = failure("outcome_unknown", Some(id), true);
                    if !formatted.is_empty() {
                        res.value["output"] = json!(formatted);
                    }
                    return res;
                };
                let result = json!({
                    "wall_time_seconds": began.elapsed().as_secs_f64(),
                    "output": formatted,
                    "exit_code": code,
                    "original_token_count": total_bytes.div_ceil(BYTES_PER_OUTPUT_TOKEN),
                });
                let newly_completed = r.completed.is_none();
                r.completed = Some(result.clone());
                if newly_completed {
                    self.record_completed(id);
                }
                return success(result);
            }
            let after = Instant::now();
            if slice_output.is_empty()
                && slice_wait_ms > 0
                && after < deadline
                && slice_started.elapsed() < Duration::from_millis(10)
            {
                tokio::time::sleep(
                    Duration::from_millis(10).min(deadline.saturating_duration_since(after)),
                )
                .await;
            }
        }

        let tail_cont = tail_buf.make_contiguous();
        let formatted = format_head_tail(
            &head,
            tail_utf8_slice(tail_cont, tail_budget),
            total_bytes,
            max_bytes,
        );
        success(json!({
            "wall_time_seconds": began.elapsed().as_secs_f64(),
            "output": formatted,
            "session_id": id,
        }))
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
