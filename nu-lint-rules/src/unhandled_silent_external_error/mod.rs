use std::{collections::HashSet, ops::ControlFlow};

use nu_lint_analysis::{
    LintLevel,
    ast::{block::BlockExt, call::CallExt, expression::ExpressionExt},
    context::LintContext,
    rule::{DetectFix, Rule},
    violation::Detection,
};
use nu_protocol::{
    BlockId,
    ast::{Block, Expr, Pipeline},
};

/// Consumers that stream their input: a failing external piped into one raises
/// no error when the pipeline's value flows on (let, condition, return).
const STREAMING: &[&str] = &[
    "lines",
    "each",
    "par-each",
    "where",
    "length",
    "first",
    "last",
    "skip",
    "take",
    "enumerate",
    "is-empty",
    "is-not-empty",
    "uniq",
    "find",
    "str join",
    "chunks",
    "reduce",
];

/// What the value of the element at `idx` flows into, when that swallows a failing external's
/// exit code: a streaming consumer or another external (both only while the value flows on, i.e.
/// the pipeline is its block's tail), or `ignore`.
fn silent_consumer(
    pipeline: &Pipeline,
    idx: usize,
    is_tail: bool,
    context: &LintContext,
) -> Option<String> {
    let next = pipeline.elements.get(idx + 1)?;
    match &next.expr.expr {
        // Only the last stage of an external-to-external pipe has its exit code checked.
        Expr::ExternalCall(..) => {
            is_tail.then(|| "it is not the last stage of an external-to-external pipe".to_string())
        }
        Expr::Call(call) => match call.builtin_name(context) {
            Some("ignore") => Some("it is piped into `ignore`".to_string()),
            Some(name) if is_tail && STREAMING.contains(&name) => {
                Some(format!("it is piped into `{name}`, which streams"))
            }
            _ => None,
        },
        _ => None,
    }
}

/// True when the element passes its inner block's value straight out: `( … )`, `do { … }`,
/// `with-env { … } { … }`.
fn is_transparent(pipeline: &Pipeline, idx: usize, context: &LintContext) -> bool {
    match &pipeline.elements[idx].expr.expr {
        Expr::Subexpression(_) => true,
        Expr::FullCellPath(path) => {
            path.tail.is_empty() && matches!(path.head.expr, Expr::Subexpression(_))
        }
        Expr::Call(call) => matches!(call.builtin_name(context), Some("do" | "with-env")),
        _ => false,
    }
}

/// True when the element's blocks yield its own value, so as a statement nu raises on their tail:
/// `if`, `for`, `while`, `loop`, `with-env`, `each`, `par-each`. (`do` and def bodies stay silent.)
fn is_statement_body(pipeline: &Pipeline, idx: usize, context: &LintContext) -> bool {
    let Expr::Call(call) = &pipeline.elements[idx].expr.expr else {
        return false;
    };
    matches!(
        call.builtin_name(context),
        Some("if" | "for" | "while" | "loop" | "with-env" | "each" | "par-each")
    )
}

/// True when the element at `idx` is a `do` that already handles failures inside it:
/// `do --ignore-errors { … }`, or `do { … } | complete`.
fn is_checking_do(pipeline: &Pipeline, idx: usize, context: &LintContext) -> bool {
    let Expr::Call(call) = &pipeline.elements[idx].expr.expr else {
        return false;
    };
    if call.builtin_name(context) != Some("do") {
        return false;
    }
    let piped_to_complete = pipeline.elements.get(idx + 1).is_some_and(|next| {
        matches!(&next.expr.expr, Expr::Call(c) if c.builtin_name(context) == Some("complete"))
    });
    piped_to_complete || call.has_named_flag("ignore-errors") || call.has_named_flag("i")
}

/// Block ids of the closures, blocks and subexpressions directly inside an element, each with
/// whether it is a body (block or closure) rather than a value (subexpression).
fn child_blocks(pipeline: &Pipeline, idx: usize, context: &LintContext) -> Vec<(BlockId, bool)> {
    let mut ids = Vec::new();
    pipeline.elements[idx]
        .expr
        .traverse_with_parent(context, None, &mut |expr, _| {
            if let Some(id) = expr.extract_block_id() {
                ids.push((id, matches!(expr.expr, Expr::Block(_) | Expr::Closure(_))));
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
    ids
}

/// Bodies of custom commands whose call is piped into a streaming consumer, `ignore` or an
/// external anywhere in the file.
fn streamed_bodies(context: &LintContext) -> HashSet<BlockId> {
    let check = |pipeline: &Pipeline, context: &LintContext| -> Vec<BlockId> {
        pipeline
            .elements
            .iter()
            .enumerate()
            .filter_map(|(i, element)| {
                let Expr::Call(call) = &element.expr.expr else {
                    return None;
                };
                let next = pipeline.elements.get(i + 1)?;
                let streams = match &next.expr.expr {
                    Expr::ExternalCall(..) => true,
                    Expr::Call(c) => c
                        .builtin_name(context)
                        .is_some_and(|n| n == "ignore" || STREAMING.contains(&n)),
                    _ => false,
                };
                if !streams {
                    return None;
                }
                context.working_set.get_decl(call.decl_id).block_id()
            })
            .collect()
    };
    context
        .ast
        .detect_in_pipelines(context, check)
        .into_iter()
        .collect()
}

struct Walk<'a> {
    context: &'a LintContext<'a>,
    streamed: HashSet<BlockId>,
    found: Vec<Detection>,
}

impl Walk<'_> {
    /// Why the external at `idx` fails silently: its consumer, or for a last stage the
    /// enclosing transparent element's consumer, or a def return that a caller streams.
    fn reason(
        &self,
        pipeline: &Pipeline,
        idx: usize,
        is_tail: bool,
        id: Option<BlockId>,
        outer: Option<&str>,
    ) -> Option<String> {
        if pipeline.elements.len() > idx + 1 {
            return silent_consumer(pipeline, idx, is_tail, self.context);
        }
        if !is_tail {
            return None;
        }
        if let Some(outer) = outer {
            return Some(outer.to_string());
        }
        id.is_some_and(|id| self.streamed.contains(&id))
            .then(|| "it is the return value of a def whose caller streams it".to_string())
    }

    /// Check every pipeline of `block`, then its nested blocks; `checked` blocks report nothing.
    /// `outer`: what the block's value flows into when the block sits in a transparent element.
    /// `flows`: the block's value is used (returned, bound, piped); as a statement nu raises.
    fn block(
        &mut self,
        block: &Block,
        id: Option<BlockId>,
        checked: bool,
        outer: Option<&str>,
        flows: bool,
    ) {
        let context = self.context;
        let count = block.pipelines.len();
        for (pi, pipeline) in block.pipelines.iter().enumerate() {
            let is_tail = flows && pi + 1 == count;
            for (i, element) in pipeline.elements.iter().enumerate() {
                if let Expr::ExternalCall(head, _) = &element.expr.expr
                    && !checked
                    && !context
                        .ast
                        .is_span_inside_try_block(context, element.expr.span)
                    && let Some(reason) = self.reason(pipeline, i, is_tail, id, outer)
                {
                    let name = head.span_text(context);
                    self.found.push(
                        Detection::from_global_span(
                            format!(
                                "External command '{name}' fails silently: {reason}, so nu raises \
                                 no error on a non-zero exit. Run it as a statement (`o> /dev/null` \
                                 to drop output), collect it first, or pipe it alone to \
                                 `complete` and check `exit_code`."
                            ),
                            element.expr.span,
                        )
                        .with_primary_label("non-zero exit goes unnoticed"),
                    );
                }
                let inner_checked = checked || is_checking_do(pipeline, i, context);
                let is_last = is_tail && pipeline.elements.len() == i + 1;
                let inner_outer = if is_transparent(pipeline, i, context) {
                    silent_consumer(pipeline, i, is_tail, context)
                        .or_else(|| outer.filter(|_| is_last).map(str::to_string))
                } else {
                    None
                };
                let bodies_flow = !is_statement_body(pipeline, i, context)
                    || is_last
                    || pipeline.elements.len() > i + 1;
                for (child, is_body) in child_blocks(pipeline, i, context) {
                    let child_block = context.working_set.get_block(child);
                    self.block(
                        child_block,
                        Some(child),
                        inner_checked,
                        inner_outer.as_deref(),
                        bodies_flow || !is_body,
                    );
                }
            }
        }
    }
}

struct UnhandledSilentExternalError;

impl DetectFix for UnhandledSilentExternalError {
    type FixInput<'a> = ();

    fn id(&self) -> &'static str {
        "unhandled_silent_external_error"
    }

    fn short_description(&self) -> &'static str {
        "External command fails silently"
    }

    fn long_description(&self) -> Option<&'static str> {
        Some(
            "Since nushell 0.98 a failing external raises an error when it runs as a statement, \
             is collected (`let x = ^cmd`, `(^cmd)`, `^cmd | str trim`, `| from json`, `| save`) \
             or is the last stage of a pipe. It stays silent when its output is piped into a \
             streaming consumer (`lines`, `each`, `where`, `length`, `first`, `is-empty`, …) \
             whose value flows on, into `ignore`, into another external whose pipe's value flows \
             on (`let x = ^a | ^b`, `^a | ^b | complete`, a def's tail: only the last stage's \
             exit code is checked; a statement `^a | ^b` raises), or when it is returned from a \
             custom command whose caller streams it. This rule flags only those silent cases. `try`, `do --ignore-errors` \
             and `do { … } | complete` count as handled. `unhandled_external_error` flags every \
             external that can fail; this rule is its subset that nu does not already catch.",
        )
    }

    fn source_link(&self) -> Option<&'static str> {
        Some("https://www.nushell.sh/commands/docs/complete.html")
    }

    fn level(&self) -> LintLevel {
        LintLevel::Warning
    }

    fn detect<'a>(&self, context: &'a LintContext) -> Vec<(Detection, Self::FixInput<'a>)> {
        let mut walk = Walk {
            context,
            streamed: streamed_bodies(context),
            found: Vec::new(),
        };
        // The file's last pipeline runs as a statement.
        walk.block(context.ast, None, false, None, false);
        Self::no_fix(walk.found)
    }
}

pub static RULE: &dyn Rule = &UnhandledSilentExternalError;

#[cfg(test)]
mod detect_bad;
#[cfg(test)]
mod ignore_good;
