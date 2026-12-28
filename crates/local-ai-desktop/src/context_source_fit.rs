//! Operator diagnostics over the production fitter; not a model-facing tool.
use crate::context_error::ContextError as CumulativePlatformError;
use crate::cumulative_deferred_result;
use local_ai_core::{ModelMessage, Sha256Digest};
use local_ai_memory::{
    ExactModelMessageTokenCounter, RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest,
};
use local_ai_store::EvidenceStore;
use serde_json::{Value, json};
use std::{cell::Cell, time::Instant};

struct Counted<'a, C> {
    inner: &'a C,
    calls: Cell<usize>,
}

impl<C: ExactModelMessageTokenCounter> ExactModelMessageTokenCounter for Counted<'_, C> {
    type Error = C::Error;
    fn count_message_tokens(&self, messages: &[ModelMessage]) -> Result<u32, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        self.inner.count_message_tokens(messages)
    }
}

/// Compare packing precision with the caller's exact configured counter.
/// Does not infer, dispatch actions, acknowledge delivery, or change cursors.
pub fn measure_retained_source_fit<C: ExactModelMessageTokenCounter>(
    original: &RoleSeparatedContextPackRequest,
    counter: &C,
    evidence: &EvidenceStore,
    margin_bytes: usize,
) -> Result<Value, CumulativePlatformError> {
    let counted = Counted {
        inner: counter,
        calls: Cell::new(0),
    };
    let mut input = original.clone();
    let started = Instant::now();
    cumulative_deferred_result::prepare_with_fit_margin(
        &mut input,
        &[],
        None,
        true,
        &counted,
        evidence,
        margin_bytes,
    )?;
    let prepare_calls = counted.calls.get();
    let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
        counted.count_message_tokens(messages)
    })
    .compile_with_complete_tool_history(input.clone(), &[])?;
    // `prepare` above uses complete-history packing. Its final check must use
    // that same mode: ordinary focused compilation can apply a smaller soft
    // target and omit optional prompt text after the fitter has preserved it.
    if input.items.iter().any(|item| {
        !compiled
            .packed
            .iter()
            .any(|packed| packed.stable_id == item.stable_id)
    }) {
        return Err(CumulativePlatformError::ModelPreflight(
            "source-fit diagnostic final compile omitted a prepared context item".into(),
        ));
    }
    let mut ranges = Vec::new();
    for item in &input.items {
        if !item.stable_id.starts_with(cumulative_deferred_result::ITEM) {
            continue;
        }
        let view: Value = serde_json::from_str(&item.content)?;
        let text = view["body"]["source_text"]
            .as_str()
            .ok_or(CumulativePlatformError::InvalidModelTurn)?;
        ranges.push(json!({"kind":view["kind"],"start":view["start_byte"],
            "end":view["end_byte"],"complete":view["complete"],
            "source_text_sha256":Sha256Digest::hash(text.as_bytes())}));
    }
    let retained = evidence.put_bytes(&serde_json::to_vec(&compiled)?)?;
    Ok(
        json!({"margin_bytes":margin_bytes,"elapsed_ms":started.elapsed().as_millis(),
        "prepare_counter_calls":prepare_calls,"total_counter_calls":counted.calls.get(),
        "exact_input_tokens":compiled.exact_input_tokens,"maximum_input_tokens":compiled.maximum_input_tokens,
        "unused_input_tokens":compiled.maximum_input_tokens.saturating_sub(compiled.exact_input_tokens),
        "ranges":ranges,"compiled_context_sha256":retained.sha256,
        "inference_dispatched":false,"cursor_acknowledged":false}),
    )
}
