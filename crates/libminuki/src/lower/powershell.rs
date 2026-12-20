//! `tree-sitter-powershell` CST static evaluator and lowerer into [`BehaviorGraph`].
//!
//! Replaces both hand-rolled PowerShell string regexes AND the nightly-only `minusone` sidecar
//! with one bounded, stable-Rust AST evaluator covering:
//! - Backtick stripping (``i`r`m``, ``i`e`x``)
//! - String `+` concatenation, `-f` format operator, `[char]` / `[char[]]` casts, `-join`,
//!   `[string]::Join`, `.Replace(...)`, `ForEach-Object` (`% { [char]$_ }`, `-bxor`)
//! - Variable propagation (`$a = 'http://' + ...; $b = irm $a; iex $b`)
//! - `[Convert]::FromBase64String(...)`, `IO.Compression.GzipStream` / `DeflateStream` (via pure-Rust `flate2`)
//! - Call operators `&("i"+"ex")`, `& (Get-Command i?m)` (only when invoked!), `[ScriptBlock]::Create(...)`
//! - `Net.WebClient.DownloadString` / `DownloadFile` / `DownloadData`

use tree_sitter::{Node, Tree};

use crate::base64::{decode_base64, decode_utf8_base64, decode_utf16le_base64};
use crate::ir::{BehaviorGraph, EffectKind, ExecTarget, FetchSource, ValueId};
use crate::lower::{
    EvalEnv, EvalVal, SimpleCmd, gunzip_bounded, inflate_bounded, lower_simple_command,
    lower_text_with_grammar, resolve_ps_wildcard_lookup,
};
use crate::parse::{Grammar, MAX_AST_NODES};
use crate::types::{ObfuscationKind, Uncertainty};
use crate::urls::extract_urls;

pub(crate) fn lower_ps_tree(
    src_str: &str,
    tree: &Tree,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) {
    let mut visited = 0usize;
    lower_ps_node(
        tree.root_node(),
        src_str.as_bytes(),
        None,
        None,
        false,
        &mut visited,
        env,
        graph,
    );
}

#[allow(clippy::too_many_arguments)]
fn lower_ps_node(
    mut node: Node<'_>,
    src: &[u8],
    stdin_val: Option<ValueId>,
    stdin_text: Option<String>,
    piped_out: bool,
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    // Collapse transparent single-child precedence wrapper nodes without consuming stack frames.
    while node.named_child_count() == 1
        && matches!(
            node.kind(),
            "logical_expression"
                | "bitwise_expression"
                | "comparison_expression"
                | "additive_expression"
                | "multiplicative_expression"
                | "format_expression"
                | "range_expression"
                | "array_literal_expression"
                | "unary_expression"
                | "logical_argument_expression"
                | "bitwise_argument_expression"
                | "comparison_argument_expression"
                | "additive_argument_expression"
                | "multiplicative_argument_expression"
                | "format_argument_expression"
                | "range_argument_expression"
                | "argument_expression"
                | "pipeline_chain"
                | "pipeline"
        )
    {
        *visited += 1;
        if *visited > MAX_AST_NODES {
            graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
            return EvalVal::dynamic(None);
        }
        node = node.named_child(0).unwrap();
    }
    *visited += 1;
    if *visited > MAX_AST_NODES || !env.tick(graph) || !env.enter_ast(graph) {
        graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        return EvalVal::dynamic(None);
    }
    let res = lower_ps_node_inner(node, src, stdin_val, stdin_text, piped_out, visited, env, graph);
    env.leave_ast();
    res
}

#[allow(clippy::too_many_arguments)]
fn lower_ps_node_inner(
    node: Node<'_>,
    src: &[u8],
    stdin_val: Option<ValueId>,
    stdin_text: Option<String>,
    piped_out: bool,
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {

    match node.kind() {
        "program" | "statement_list" | "statement_block" | "script_block_body"
        | "script_block" | "script_block_expression" => {
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "empty_statement")
                .collect();
            let mut last = EvalVal::default();
            // Track pending dynamic exec target (e.g. `([char]105+[char]101+[char]120)` -> `"iex"`
            // or `sudo &(gcm *i*e*x*)(irm ...)` where `background_operator` splits `&(gcm ...)` and `(irm ...)`).
            let mut pending_exec: Option<(String, Vec<ObfuscationKind>)> = None;
            let mut saw_bg_op = false;

            for child in children {
                if child.kind() == "background_operator" {
                    saw_bg_op = true;
                    continue;
                }
                if saw_bg_op && child.kind() == "ERROR" {
                    let ev = eval_ps_command_name_expr(child, src, true, visited, env, graph);
                    if let Some(ref name) = ev.text
                        && matches!(
                            name.to_ascii_lowercase().as_str(),
                            "iex" | "invoke-expression" | "icm" | "invoke-command"
                        )
                    {
                        pending_exec = Some((name.clone(), ev.obfuscations));
                        saw_bg_op = false;
                        continue;
                    }
                    saw_bg_op = false;
                } else {
                    saw_bg_op = false;
                }

                let cur = lower_ps_node(child, src, None, None, false, visited, env, graph);

                // If previous sibling evaluated to `"iex"` / `"invoke-expression"` and this sibling
                // produced a Fetch/Decode ValueId (e.g. `(irm ...)`), link them into `Run`!
                if let Some((ref interp, ref exec_obf)) = pending_exec {
                    if let Some(vid) = cur.value_id {
                        let mut obf = exec_obf.clone();
                        for o in &cur.obfuscations {
                            if !obf.contains(o) {
                                obf.push(*o);
                            }
                        }
                        graph.add_effect(
                            EffectKind::Run {
                                target: ExecTarget::Value(vid),
                                interpreter: interp.clone(),
                            },
                            obf,
                        );
                        pending_exec = None;
                        last = cur;
                        continue;
                    }
                }

                // Check if this sibling itself evaluated to `"iex"` / `"invoke-expression"` (e.g. `([char]105+...)`)
                if child.kind() == "ERROR"
                    && let Some(ref t) = cur.text
                    && matches!(
                        t.trim().to_ascii_lowercase().as_str(),
                        "iex" | "invoke-expression"
                    )
                {
                    pending_exec = Some((t.trim().to_ascii_lowercase(), cur.obfuscations.clone()));
                } else {
                    pending_exec = None;
                }
                last = cur;
            }
            last
        }

        "ERROR" => {
            // `tree-sitter-powershell` parses POSIX-style `./a.exe` or `.\a.exe` as an ERROR node
            // (`(ERROR (command_invokation_operator ".") (simple_name "a") (simple_name "exe"))`).
            let raw = node_text(node, src);
            let trimmed = raw.trim();
            if (trimmed.starts_with("./") || trimmed.starts_with(".\\") || trimmed.starts_with("~/"))
                && !trimmed.contains(char::is_whitespace)
                && let Some(path) = crate::ir::NormalizedPath::parse(trimmed)
            {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Path(path),
                        interpreter: "direct".into(),
                    },
                    Vec::new(),
                );
                return EvalVal::literal(trimmed);
            }
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
            let mut last = EvalVal::default();
            let mut idx = 0usize;
            while idx < children.len() {
                // Inside PowerShell `ERROR` blocks (`if(1){... && ./a}`, `&{... && ./a}`),
                // `./a` splits into adjacent `(command_invokation_operator ".") (simple_name "a")`.
                if children[idx].kind() == "command_invokation_operator"
                    && idx + 1 < children.len()
                    && children[idx + 1].kind() == "simple_name"
                    && node_text(children[idx], src).trim() == "."
                {
                    let start = children[idx].start_byte();
                    let end = children[idx + 1].end_byte();
                    if start < end && end <= src.len() {
                        let span = std::str::from_utf8(&src[start..end]).unwrap_or("").trim();
                        if (span.starts_with("./") || span.starts_with(".\\"))
                            && let Some(path) = crate::ir::NormalizedPath::parse(span)
                        {
                            graph.add_effect(
                                EffectKind::Run {
                                    target: ExecTarget::Path(path),
                                    interpreter: "direct".into(),
                                },
                                Vec::new(),
                            );
                            idx += 2;
                            continue;
                        }
                    }
                }
                last = lower_ps_node(children[idx], src, None, None, false, visited, env, graph);
                idx += 1;
            }
            last
        }

        "if_statement" => {
            let mut cursor = node.walk();
            let mut last = EvalVal::default();
            for child in node.named_children(&mut cursor) {
                last = lower_ps_node(child, src, None, None, false, visited, env, graph);
            }
            last
        }

        "assignment_expression" => {
            let lhs = node
                .named_child(0)
                .map(|n| extract_ps_var_name(n, src))
                .unwrap_or_default();
            let val = if let Some(rhs) = node.child_by_field_name("value") {
                lower_ps_node(rhs, src, None, None, false, visited, env, graph)
            } else if let Some(rhs) = node.named_child(node.named_child_count().saturating_sub(1)) {
                lower_ps_node(rhs, src, None, None, false, visited, env, graph)
            } else {
                EvalVal::default()
            };
            if !lhs.is_empty() {
                env.set_var(&lhs, val.clone(), graph);
            }
            val
        }

        "pipeline" | "pipeline_chain" => {
            let mut cursor = node.walk();
            let stages: Vec<Node<'_>> = node
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "empty_statement")
                .collect();
            if stages.len() == 1 {
                return lower_ps_node(
                    stages[0],
                    src,
                    stdin_val,
                    stdin_text,
                    piped_out,
                    visited,
                    env,
                    graph,
                );
            }
            let mut cur = EvalVal {
                text: stdin_text,
                value_id: stdin_val,
                obfuscations: Vec::new(),
            };
            for (idx, stage) in stages.iter().enumerate() {
                // Check whether the separator before this stage was `&&`/`||` (list) vs `|` (pipe).
                if idx > 0 {
                    let prev_end = stages[idx - 1].end_byte();
                    let cur_start = stage.start_byte();
                    if prev_end <= cur_start && cur_start <= src.len() {
                        let gap = std::str::from_utf8(&src[prev_end..cur_start]).unwrap_or("");
                        if gap.contains("&&") || gap.contains("||") {
                            cur = EvalVal::default();
                        }
                    }
                }
                let next_is_pipe = if idx + 1 < stages.len() {
                    let cur_end = stage.end_byte();
                    let next_start = stages[idx + 1].start_byte();
                    if cur_end <= next_start && next_start <= src.len() {
                        let gap = std::str::from_utf8(&src[cur_end..next_start]).unwrap_or("");
                        !gap.contains("&&") && !gap.contains("||")
                    } else {
                        true
                    }
                } else {
                    piped_out
                };
                // Special case: `((0x69, 0x72, ...) | % { [char]$_ })` or `| ForEach-Object { [char]($_ -bxor K) }`
                if idx > 0
                    && let Some(mapped) = try_eval_ps_foreach_chars(*stage, src, &cur, visited, env, graph)
                {
                    cur = mapped;
                    continue;
                }
                // MR-36: Bind `$_` / `$psitem` to upstream pipeline value inside `% { ... }` / `ForEach-Object { ... }`
                let is_foreach_stage = idx > 0 && {
                    let sraw = node_text(*stage, src).trim_start().to_ascii_lowercase();
                    sraw.starts_with('%')
                        || sraw.starts_with("foreach-object")
                        || sraw.starts_with("foreach ")
                        || sraw.starts_with("foreach{")
                };
                if is_foreach_stage && (cur.value_id.is_some() || cur.text.is_some()) {
                    let prev_under = env.get_var("_").cloned();
                    let prev_item = env.get_var("psitem").cloned();
                    env.set_var("_", cur.clone(), graph);
                    env.set_var("psitem", cur.clone(), graph);
                    cur = lower_ps_node(
                        *stage,
                        src,
                        cur.value_id,
                        cur.text.clone(),
                        next_is_pipe,
                        visited,
                        env,
                        graph,
                    );
                    if let Some(v) = prev_under {
                        env.set_var("_", v, graph);
                    } else {
                        env.vars.remove("_");
                    }
                    if let Some(v) = prev_item {
                        env.set_var("psitem", v, graph);
                    } else {
                        env.vars.remove("psitem");
                    }
                    continue;
                }
                cur = lower_ps_node(
                    *stage,
                    src,
                    cur.value_id,
                    cur.text.clone(),
                    next_is_pipe,
                    visited,
                    env,
                    graph,
                );
            }
            cur
        }

        "command" => lower_ps_command(
            node,
            src,
            stdin_val,
            stdin_text,
            piped_out,
            visited,
            env,
            graph,
        ),

        "invokation_expression" => eval_ps_invocation(node, src, visited, env, graph),

        "member_access" | "member_access_expression" => {
            // `$w.DownloadString ($u)` (space before parens) -> member_access with member_name DownloadString!
            let raw_low = node_text(node, src).to_ascii_lowercase();
            if raw_low.ends_with(".downloadstring")
                || raw_low.ends_with(".downloadfile")
                || raw_low.ends_with(".downloaddata")
            {
                let vid = graph.alloc_value();
                graph.add_effect(
                    EffectKind::Fetch {
                        source: FetchSource::RawSocket {
                            host: "dynamic-url".into(),
                            port: "0".into(),
                        },
                        output: vid,
                        tool: "Net.WebClient.DownloadString".into(),
                    },
                    Vec::new(),
                );
                return EvalVal::dynamic(Some(vid));
            }
            // `(Invoke-WebRequest ...).Content` -> preserve the Fetch's ValueId & obfuscations!
            // Plain filename/path tokens like `a.exe` or `$env:TEMP\x.sh` must keep their full text!
            if let Some(obj) = node.named_child(0)
                && matches!(
                    obj.kind(),
                    "parenthesized_expression"
                        | "invokation_expression"
                        | "variable"
                        | "sub_expression"
                        | "command"
                )
                && !(obj.kind() == "variable" && (raw_low.contains('\\') || raw_low.contains('/')))
            {
                return lower_ps_node(obj, src, None, None, false, visited, env, graph);
            }
            let raw = node_text(node, src);
            let (cleaned, had_bt) = strip_ps_backticks(&raw);
            let mut ev = EvalVal::literal(cleaned);
            if had_bt {
                ev.push_obf(ObfuscationKind::BacktickEscape);
            }
            ev
        }

        "format_expression" | "format_argument_expression" => {
            eval_ps_format_expr(node, src, visited, env, graph)
        }

        "additive_expression" | "additive_argument_expression" => {
            eval_ps_additive_expr(node, src, visited, env, graph)
        }

        "expression_with_unary_operator" => {
            eval_ps_unary_op(node, src, visited, env, graph)
        }

        "cast_expression" => eval_ps_cast(node, src, visited, env, graph),

        "array_literal_expression" => eval_ps_array_or_single(node, src, visited, env, graph),

        "element_access" => {
            // `'1sp.p/elpmaxe.pord//:ptth'[-1..-25]` (negative reverse slice)
            if let Some(target) = node.named_child(0) {
                let base_val = lower_ps_node(target, src, None, None, false, visited, env, graph);
                let raw = node_text(node, src);
                if let (Some(base_s), Some(bracket_start)) = (base_val.text.as_deref(), raw.rfind('[')) {
                    let slice = raw[bracket_start + 1..].trim_end_matches(']').trim();
                    if let Some((start_s, end_s)) = slice.split_once("..")
                        && start_s.trim() == "-1"
                        && let Ok(neg_end) = end_s.trim().parse::<isize>()
                        && neg_end < 0
                    {
                        let count = (-neg_end) as usize;
                        let reversed: String = base_s.chars().rev().take(count).collect();
                        graph.unfolded_snippets.push(reversed.clone());
                        let mut ev = EvalVal::literal(reversed);
                        ev.obfuscations = base_val.obfuscations;
                        ev.push_obf(ObfuscationKind::StringReverse);
                        return ev;
                    }
                }
                return base_val;
            }
            EvalVal::default()
        }

        "argument_list" | "argument_expression_list" => {
            let mut cursor = node.walk();
            let mut preferred: Option<EvalVal> = None;
            let mut last = EvalVal::default();
            for child in node.named_children(&mut cursor) {
                let ev = lower_ps_node(child, src, None, None, false, visited, env, graph);
                if preferred.is_none() && (ev.value_id.is_some() || !ev.obfuscations.is_empty()) {
                    preferred = Some(ev.clone());
                }
                last = ev;
            }
            preferred.unwrap_or(last)
        }

        "parenthesized_expression" | "sub_expression" => {
            let mut cursor = node.walk();
            let mut last = EvalVal::default();
            for child in node.named_children(&mut cursor) {
                last = lower_ps_node(child, src, None, None, false, visited, env, graph);
            }
            last
        }

        "string_literal" | "expandable_string_literal" | "verbatim_string_characters" => {
            eval_ps_string(node, src, visited, env, graph)
        }

        "variable" => {
            let raw = node_text(node, src);
            let name = raw
                .trim_start_matches('$')
                .trim_matches(|c| c == '{' || c == '}');
            if let Some(bound) = env.get_var(name).cloned() {
                let mut ev = bound;
                ev.push_obf(ObfuscationKind::VariableFold);
                ev
            } else {
                EvalVal::literal(raw)
            }
        }

        "integer_literal" | "decimal_integer_literal" | "hexadecimal_integer_literal" => {
            EvalVal::literal(node_text(node, src))
        }

        "generic_token" | "command_name" => {
            let raw = node_text(node, src);
            let (cleaned, had_bt) = strip_ps_backticks(&raw);
            let mut ev = EvalVal::literal(cleaned);
            if had_bt {
                ev.push_obf(ObfuscationKind::BacktickEscape);
            }
            ev
        }

        // Transparent wrapper expression nodes in `tree-sitter-powershell`'s precedence grammar
        "logical_expression"
        | "bitwise_expression"
        | "comparison_expression"
        | "multiplicative_expression"
        | "range_expression"
        | "unary_expression"
        | "logical_argument_expression"
        | "bitwise_argument_expression"
        | "comparison_argument_expression"
        | "multiplicative_argument_expression"
        | "range_argument_expression"
        | "argument_expression" => {
            if node.named_child_count() == 1 {
                return lower_ps_node(
                    node.named_child(0).unwrap(),
                    src,
                    stdin_val,
                    stdin_text,
                    piped_out,
                    visited,
                    env,
                    graph,
                );
            }
            // Check for `-join` / `-replace` inside comparison_expression
            let raw = node_text(node, src);
            let low = raw.to_ascii_lowercase();
            if low.contains("-join") || low.contains("-replace") {
                return eval_ps_comparison_ops(node, src, visited, env, graph);
            }
            let mut cursor = node.walk();
            let mut last = EvalVal::default();
            for child in node.named_children(&mut cursor) {
                last = lower_ps_node(child, src, stdin_val, stdin_text.clone(), piped_out, visited, env, graph);
            }
            last
        }

        _ => {
            if node.named_child_count() == 0 {
                let raw = node_text(node, src);
                let (cleaned, had_bt) = strip_ps_backticks(&raw);
                let mut ev = EvalVal::literal(cleaned);
                if had_bt {
                    ev.push_obf(ObfuscationKind::BacktickEscape);
                }
                ev
            } else {
                let mut cursor = node.walk();
                let mut last = EvalVal::default();
                for child in node.named_children(&mut cursor) {
                    last = lower_ps_node(
                        child,
                        src,
                        stdin_val,
                        stdin_text.clone(),
                        piped_out,
                        visited,
                        env,
                        graph,
                    );
                }
                last
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_ps_command(
    node: Node<'_>,
    src: &[u8],
    stdin_val: Option<ValueId>,
    stdin_text: Option<String>,
    piped_out: bool,
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let mut has_call_op = false;
    let mut cmd_name_val: Option<EvalVal> = None;
    let mut args: Vec<EvalVal> = Vec::new();
    let mut obf: Vec<ObfuscationKind> = Vec::new();
    let mut redirect_out: Option<String> = None;

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "command_invokation_operator" => {
                has_call_op = true;
            }
            "command_name" => {
                let raw = node_text(child, src);
                let (cleaned, had_bt) = strip_ps_backticks(&raw);
                let mut ev = EvalVal::literal(cleaned);
                if had_bt {
                    ev.push_obf(ObfuscationKind::BacktickEscape);
                }
                cmd_name_val = Some(ev);
            }
            "command_name_expr" => {
                // `&("i"+"ex")` or `& (Get-Command i?m)` or `& $c`
                let ev = eval_ps_command_name_expr(child, src, has_call_op, visited, env, graph);
                cmd_name_val = Some(ev);
            }
            "command_elements" => {
                // When `tree-sitter-powershell` hits a syntax error inside plain POSIX-style args
                // (e.g. `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs` where `.` in
                // `--tlsv1.2` triggers an ERROR node that tears `https:` apart from `//host`),
                // preserve the raw tokens cleanly as long as there is no PowerShell expression syntax.
                if child.has_error() {
                    let raw_elems = node_text(child, src);
                    if !raw_elems.contains(['$', '(', '`', '{', '>']) {
                        for tok in raw_elems.split_whitespace() {
                            let cleaned = tok.trim_matches(['"', '\'']);
                            if !cleaned.is_empty() {
                                args.push(EvalVal::literal(cleaned));
                            }
                        }
                        continue;
                    }
                }
                let mut ec = child.walk();
                let elems: Vec<Node<'_>> = child.named_children(&mut ec).collect();
                let mut ei = 0usize;
                let mut saw_sep = true;
                while ei < elems.len() {
                    let elem = elems[ei];
                    match elem.kind() {
                        "command_argument_sep" => {
                            saw_sep = true;
                            ei += 1;
                            continue;
                        }
                        "redirection" => {
                            let rtext = node_text(elem, src);
                            if let Some(target) = rtext.split('>').last().map(str::trim)
                                && !target.is_empty()
                            {
                                redirect_out = Some(target.trim_matches(['"', '\'']).to_string());
                            }
                            saw_sep = true;
                        }
                        "command_parameter" => {
                            let raw = node_text(elem, src);
                            let (cleaned, had_bt) = strip_ps_backticks(&raw);
                            let mut ev = EvalVal::literal(cleaned);
                            if had_bt {
                                ev.push_obf(ObfuscationKind::BacktickEscape);
                            }
                            args.push(ev);
                            saw_sep = false;
                        }
                        _ => {
                            // `tree-sitter-powershell` splits `iex (New-Object Net.WebClient).DownloadString(...)`
                            // into TWO sibling command_elements: `[member_access .DownloadString]` followed by
                            // `[argument_list (...)]`. Pair them so evaluated `.Replace(...)` URLs attach directly!
                            let elem_low = node_text(elem, src).trim().to_ascii_lowercase();
                            let member_opt = if elem_low.ends_with(".downloadstring") {
                                Some("downloadstring")
                            } else if elem_low.ends_with(".downloadfile") {
                                Some("downloadfile")
                            } else if elem_low.ends_with(".downloaddata") {
                                Some("downloaddata")
                            } else {
                                None
                            };
                            if let Some(member) = member_opt
                                && ei + 1 < elems.len()
                                && elems[ei + 1].kind() == "argument_list"
                            {
                                let arg_nodes = collect_argument_expressions(&elems[ei + 1]);
                                let eval_args: Vec<EvalVal> = arg_nodes
                                    .iter()
                                    .map(|a| lower_ps_node(*a, src, None, None, false, visited, env, graph))
                                    .collect();
                                let mut call_obf = Vec::new();
                                for a in &eval_args {
                                    for o in &a.obfuscations {
                                        if !call_obf.contains(o) {
                                            call_obf.push(*o);
                                        }
                                    }
                                }
                                let url_arg = eval_args
                                    .first()
                                    .and_then(|a| a.text.as_deref())
                                    .unwrap_or("");
                                let urls = extract_urls(url_arg);
                                let vid = graph.alloc_value();
                                if urls.is_empty() {
                                    graph.add_effect(
                                        EffectKind::Fetch {
                                            source: FetchSource::RawSocket {
                                                host: "dynamic-url".into(),
                                                port: "0".into(),
                                            },
                                            output: vid,
                                            tool: format!("Net.WebClient.{member}"),
                                        },
                                        call_obf.clone(),
                                    );
                                } else {
                                    for u in &urls {
                                        graph.add_effect(
                                            EffectKind::Fetch {
                                                source: FetchSource::Url(u.clone()),
                                                output: vid,
                                                tool: format!("Net.WebClient.{member}"),
                                            },
                                            call_obf.clone(),
                                        );
                                    }
                                }
                                if member == "downloadfile"
                                    && let Some(path_str) =
                                        eval_args.get(1).and_then(|a| a.text.as_deref())
                                    && let Some(path) = crate::ir::NormalizedPath::parse(path_str)
                                {
                                    graph.add_effect(
                                        EffectKind::Write { input: vid, path },
                                        call_obf.clone(),
                                    );
                                }
                                args.push(EvalVal {
                                    text: None,
                                    value_id: Some(vid),
                                    obfuscations: call_obf,
                                });
                                saw_sep = false;
                                ei += 2;
                                continue;
                            }
                            let ev = lower_ps_node(elem, src, None, None, false, visited, env, graph);
                            // Glue adjacent elements without separator (`$env:TEMP` + `\x.sh` -> `$env:TEMP\x.sh`)
                            if !saw_sep
                                && ev.value_id.is_none()
                                && let Some(ref add_text) = ev.text
                                && let Some(prev) = args.last_mut()
                                && prev.value_id.is_none()
                                && let Some(ref mut prev_text) = prev.text
                            {
                                prev_text.push_str(add_text);
                                for o in ev.obfuscations {
                                    prev.push_obf(o);
                                }
                            } else {
                                args.push(ev);
                            }
                            saw_sep = false;
                        }
                    }
                    ei += 1;
                }
            }
            _ => {}
        }
    }

    let Some(name_ev) = cmd_name_val else {
        return EvalVal::default();
    };
    for o in &name_ev.obfuscations {
        if !obf.contains(o) {
            obf.push(*o);
        }
    }
    let name = name_ev.text.unwrap_or_default();
    let name_low = name.to_ascii_lowercase();

    // Special PowerShell object construction (`New-Object IO.MemoryStream(,[Convert]::FromBase64String(...))`,
    // `New-Object IO.Compression.GzipStream(...)`, `New-Object IO.StreamReader(...)`, `New-Object Net.WebClient`)
    if name_low == "new-object" {
        return eval_ps_new_object(&args, &obf, env, graph);
    }

    // MR-37: If `iex` / `Invoke-Expression` is called with an expression that could not be
    // statically resolved to either text or a tracked `ValueId`, record an uncertainty instead
    // of silently returning `Clean`.
    if matches!(name_low.as_str(), "iex" | "invoke-expression")
        && stdin_val.is_none()
        && !args.is_empty()
        && args.iter().any(|a| a.text.is_none() && a.value_id.is_none())
    {
        graph.record_uncertainty(Uncertainty::UnresolvedDynamicTarget {
            interpreter: name_low.clone(),
        });
    }

    let simple = SimpleCmd {
        name,
        args,
        stdin_val,
        stdin_text,
        redirect_out,
        redirect_in: None,
        obfuscations: obf.clone(),
        ps_call_operator: has_call_op,
        piped_out,
    };
    let (out_val, out_text) = lower_simple_command(simple, env, graph);
    EvalVal {
        text: out_text,
        value_id: out_val,
        obfuscations: obf,
    }
}

/// Evaluates `&("i"+"ex")`, `& (Get-Command i?m)`, `& (gcm *i*e*x*)`, or `& $c`.
fn eval_ps_command_name_expr(
    node: Node<'_>,
    src: &[u8],
    has_call_op: bool,
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    // Check if the inner expression is a `Get-Command` / `gcm` / `gal` call
    let raw = node_text(node, src);
    let low = raw.to_ascii_lowercase();
    if has_call_op
        && (low.contains("get-command")
            || low.contains("gcm ")
            || low.contains("get-alias")
            || low.contains("gal "))
    {
        let tokens: Vec<&str> = raw
            .trim_matches(|c| matches!(c, '(' | ')' | ' '))
            .split_whitespace()
            .collect();
        if let Some(resolved) = resolve_ps_wildcard_lookup(&tokens) {
            let mut ev = EvalVal::literal(resolved);
            ev.push_obf(ObfuscationKind::DynamicLookup);
            graph.record_obfuscation(ObfuscationKind::DynamicLookup);
            return ev;
        }
    }

    let mut cursor = node.walk();
    let mut last = EvalVal::default();
    for child in node.named_children(&mut cursor) {
        last = lower_ps_node(child, src, None, None, false, visited, env, graph);
    }
    last
}

/// Handles static & member method calls:
/// - `[Convert]::FromBase64String("...")`
/// - `[System.Text.Encoding]::UTF8.GetString(...)` / `Unicode.GetString(...)`
/// - `[string]::Join("", ...)`
/// - `[ScriptBlock]::Create(...).Invoke()`
/// - `(New-Object Net.WebClient).DownloadString("...")` / `DownloadFile("...", "...")`
/// - `"...".Replace("a", "b")`
/// - `(New-Object IO.StreamReader(...)).ReadToEnd()`
fn eval_ps_invocation(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    if children.is_empty() {
        return EvalVal::default();
    }

    let target_node = children[0];
    let target_raw = node_text(target_node, src);
    let target_low = target_raw.to_ascii_lowercase();
    let member = children
        .iter()
        .find(|c| c.kind() == "member_name")
        .map(|m| node_text(*m, src).trim().to_ascii_lowercase())
        .unwrap_or_default();

    let arg_nodes: Vec<Node<'_>> = children
        .iter()
        .find(|c| c.kind() == "argument_list")
        .map(collect_argument_expressions)
        .unwrap_or_default();

    let eval_args: Vec<EvalVal> = arg_nodes
        .iter()
        .map(|a| lower_ps_node(*a, src, None, None, false, visited, env, graph))
        .collect();

    // 1. `[Convert]::FromBase64String("...")`
    if member == "frombase64string" {
        if let Some(b64) = eval_args.first().and_then(|a| a.text.as_deref()) {
            let mut obf = vec![ObfuscationKind::Base64Decode];
            graph.record_obfuscation(ObfuscationKind::Base64Decode);
            if let Some(bytes) = decode_base64(b64, crate::types::DEFAULT_MAX_DECODED_B64_BYTES) {
                // Check if gzipped bytes (`1f 8b`) or plain UTF-8 / UTF-16LE text
                if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
                    if let Some(unpacked) = gunzip_bounded(&bytes) {
                        obf.push(ObfuscationKind::GzipDecompress);
                        graph.record_obfuscation(ObfuscationKind::GzipDecompress);
                        graph.record_decoded_payload(unpacked.clone());
                        graph.unfolded_snippets.push(unpacked.clone());
                        return EvalVal {
                            text: Some(unpacked),
                            value_id: None,
                            obfuscations: obf,
                        };
                    }
                }
                if let Some(s) = decode_utf8_base64(b64, crate::types::DEFAULT_MAX_DECODED_B64_BYTES)
                    .or_else(|| decode_utf16le_base64(b64, crate::types::DEFAULT_MAX_DECODED_B64_BYTES))
                {
                    graph.record_decoded_payload(s.clone());
                    graph.unfolded_snippets.push(s.clone());
                    return EvalVal {
                        text: Some(s),
                        value_id: None,
                        obfuscations: obf,
                    };
                }
                // Try raw deflate stream (used with IO.Compression.DeflateStream)
                if let Some(unpacked) = inflate_bounded(&bytes) {
                    obf.push(ObfuscationKind::GzipDecompress);
                    graph.record_obfuscation(ObfuscationKind::GzipDecompress);
                    graph.record_decoded_payload(unpacked.clone());
                    graph.unfolded_snippets.push(unpacked.clone());
                    return EvalVal {
                        text: Some(unpacked),
                        value_id: None,
                        obfuscations: obf,
                    };
                }
            }
            let vid = graph.alloc_value();
            graph.record_uncertainty(Uncertainty::UndecodableEncodedPayload);
            graph.add_effect(
                EffectKind::Decode {
                    input: None,
                    output: vid,
                    decodable: false,
                    kind: "FromBase64String".into(),
                },
                obf.clone(),
            );
            return EvalVal {
                text: None,
                value_id: Some(vid),
                obfuscations: obf,
            };
        }
    }

    // 2. `[System.Text.Encoding]::UTF8.GetString(...)` / `ReadToEnd()` /
    //    `IO.MemoryStream(...)` / `IO.Compression.GzipStream(...)` / `IO.StreamReader(...)`
    //    -> propagate inner decoded value
    if matches!(member.as_str(), "getstring" | "readtoend") {
        if member == "getstring"
            && let Some(first) = eval_args.first()
        {
            return first.clone();
        }
        return lower_ps_node(target_node, src, None, None, false, visited, env, graph);
    }
    if matches!(
        member.as_str(),
        "memorystream" | "gzipstream" | "deflatestream" | "streamreader"
    ) {
        for a in &eval_args {
            if a.text.is_some() || a.value_id.is_some() {
                return a.clone();
            }
        }
    }

    // 3. `[string]::Join(sep, items)`
    if member == "join" && target_low.contains("string") && eval_args.len() >= 2 {
        let sep = eval_args[0].text.as_deref().unwrap_or("");
        let mut pieces = Vec::new();
        for a in arg_nodes.iter().skip(1) {
            for item in collect_ps_array_items(*a, src, visited, env, graph) {
                if let Some(t) = item.text {
                    pieces.push(t);
                }
            }
        }
        let joined = pieces.join(sep);
        graph.unfolded_snippets.push(joined.clone());
        let mut ev = EvalVal::literal(joined);
        ev.push_obf(ObfuscationKind::StringConcat);
        return ev;
    }

    // 4. `"...".Replace(old, new)` (supports chained `.Replace(...).Replace(...)`)
    if member == "replace" {
        let base_val = lower_ps_node(target_node, src, None, None, false, visited, env, graph);
        let mut flat_args: Vec<EvalVal> = Vec::new();
        for a in &arg_nodes {
            flat_args.extend(collect_ps_array_items(*a, src, visited, env, graph));
        }
        if flat_args.len() >= 2
            && let (Some(base_s), Some(old), Some(new)) = (
                base_val.text,
                flat_args[0].text.as_deref(),
                flat_args[1].text.as_deref(),
            )
            && !old.is_empty()
            && base_s.len() <= 16_384
            && new.len() <= 256
        {
            let replaced = base_s.replace(old, new);
            graph.unfolded_snippets.push(replaced.clone());
            let mut ev = EvalVal::literal(replaced);
            ev.obfuscations = base_val.obfuscations;
            ev.push_obf(ObfuscationKind::StringReplace);
            return ev;
        }
    }

    // 4b. `"...".Substring(start[, len])` (MR-37)
    if member == "substring" {
        let base_val = lower_ps_node(target_node, src, None, None, false, visited, env, graph);
        let mut flat_args: Vec<EvalVal> = Vec::new();
        for a in &arg_nodes {
            flat_args.extend(collect_ps_array_items(*a, src, visited, env, graph));
        }
        if let Some(base_s) = base_val.text
            && let Some(start) = flat_args
                .first()
                .and_then(|v| v.text.as_deref())
                .and_then(parse_ps_int)
        {
            let chars: Vec<char> = base_s.chars().collect();
            let s_idx = (start as usize).min(chars.len());
            let end_idx = match flat_args
                .get(1)
                .and_then(|v| v.text.as_deref())
                .and_then(parse_ps_int)
            {
                Some(len) => s_idx.saturating_add(len as usize).min(chars.len()),
                None => chars.len(),
            };
            let sliced: String = chars[s_idx..end_idx].iter().collect();
            graph.unfolded_snippets.push(sliced.clone());
            let mut ev = EvalVal::literal(sliced);
            ev.obfuscations = base_val.obfuscations;
            ev.push_obf(ObfuscationKind::EnvVarSlice);
            return ev;
        }
    }

    // 5. `[ScriptBlock]::Create(...)` / `.Invoke()`
    if member == "create" && target_low.contains("scriptblock") {
        if let Some(first) = eval_args.first() {
            let obf = first.obfuscations.clone();
            if let Some(vid) = first.value_id {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Value(vid),
                        interpreter: "[ScriptBlock]::Create".into(),
                    },
                    obf.clone(),
                );
            } else if let Some(ref script_text) = first.text {
                for o in &obf {
                    graph.record_obfuscation(*o);
                }
                lower_text_with_grammar(script_text, Grammar::PowerShell, env, graph);
            }
            return EvalVal {
                text: first.text.clone(),
                value_id: first.value_id,
                obfuscations: obf,
            };
        }
    }
    if member == "invoke" {
        return lower_ps_node(target_node, src, None, None, false, visited, env, graph);
    }

        // 6. `(New-Object Net.WebClient).DownloadString(url)` / `DownloadFile(url, path)` / `DownloadData(url)`
    if matches!(
        member.as_str(),
        "downloadstring" | "downloadfile" | "downloaddata"
    ) {
        let mut obf = Vec::new();
        for a in &eval_args {
            for o in &a.obfuscations {
                if !obf.contains(o) {
                    obf.push(*o);
                }
            }
        }
        let url_arg = eval_args.first().and_then(|a| a.text.as_deref()).unwrap_or("");
        let urls = extract_urls(url_arg);
        let vid = graph.alloc_value();
        if urls.is_empty() {
            // Dynamic URL argument (`$w.DownloadString($u)`) -> untrusted fetch
            graph.add_effect(
                EffectKind::Fetch {
                    source: FetchSource::RawSocket {
                        host: "dynamic-url".into(),
                        port: "0".into(),
                    },
                    output: vid,
                    tool: format!("Net.WebClient.{member}"),
                },
                obf.clone(),
            );
        } else {
            for u in &urls {
                graph.add_effect(
                    EffectKind::Fetch {
                        source: FetchSource::Url(u.clone()),
                        output: vid,
                        tool: format!("Net.WebClient.{member}"),
                    },
                    obf.clone(),
                );
            }
        }
        if member == "downloadfile"
            && let Some(path_str) = eval_args.get(1).and_then(|a| a.text.as_deref())
            && let Some(path) = crate::ir::NormalizedPath::parse(path_str)
        {
            graph.add_effect(EffectKind::Write { input: vid, path }, obf.clone());
        }
        return EvalVal {
            text: None,
            value_id: Some(vid),
            obfuscations: obf,
        };
    }

    // 7. `(New-Object Net.WebClient).UploadFile(url, path)` / `UploadData`
    if matches!(member.as_str(), "uploadfile" | "uploaddata" | "uploadstring") {
        let url_arg = eval_args.first().and_then(|a| a.text.as_deref()).unwrap_or("");
        if let Some(u) = extract_urls(url_arg).into_iter().next() {
            graph.add_effect(
                EffectKind::Send {
                    input: eval_args.get(1).and_then(|a| a.value_id),
                    destination: FetchSource::Url(u),
                },
                Vec::new(),
            );
        }
        return EvalVal::default();
    }

    // Default: evaluate target node so nested sub-invocations still run
    lower_ps_node(target_node, src, None, None, false, visited, env, graph)
}

fn eval_ps_new_object(
    args: &[EvalVal],
    obf: &[ObfuscationKind],
    _env: &mut EvalEnv,
    _graph: &mut BehaviorGraph,
) -> EvalVal {
    // Propagate any decoded text/value carried inside `New-Object IO.MemoryStream(,$bytes)`,
    // `New-Object IO.Compression.GzipStream($s, ...)`, `New-Object IO.StreamReader($gz)`.
    for a in args {
        if a.value_id.is_some() || !a.obfuscations.is_empty() {
            let mut merged = a.clone();
            if let Some(ref mut t) = merged.text {
                // If type name was glued onto the decoded payload (e.g. `IO.MemoryStreamirm ...`),
                // strip any leading `IO.*` / `System.IO.*` class-name prefix.
                for prefix in [
                    "System.IO.MemoryStream",
                    "IO.MemoryStream",
                    "System.IO.Compression.GzipStream",
                    "IO.Compression.GzipStream",
                    "System.IO.Compression.DeflateStream",
                    "IO.Compression.DeflateStream",
                    "System.IO.StreamReader",
                    "IO.StreamReader",
                ] {
                    if let Some(stripped) = t
                        .to_ascii_lowercase()
                        .strip_prefix(&prefix.to_ascii_lowercase())
                        .map(|_| t[prefix.len()..].to_string())
                    {
                        *t = stripped;
                        break;
                    }
                }
            }
            for o in obf {
                merged.push_obf(*o);
            }
            return merged;
        }
    }
    for a in args.iter().skip(1) {
        if a.text.is_some() || a.value_id.is_some() {
            let mut merged = a.clone();
            for o in obf {
                merged.push_obf(*o);
            }
            return merged;
        }
    }
    EvalVal::default()
}

fn eval_ps_format_expr(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    if node.named_child_count() == 1 {
        return lower_ps_node(
            node.named_child(0).unwrap(),
            src,
            None,
            None,
            false,
            visited,
            env,
            graph,
        );
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    if let Some(op_idx) = children.iter().position(|c| c.kind() == "format_operator")
        && op_idx > 0
        && op_idx + 1 < children.len()
    {
        let fmt_val = lower_ps_node(children[op_idx - 1], src, None, None, false, visited, env, graph);
        let rhs_items = collect_ps_array_items(children[op_idx + 1], src, visited, env, graph);
        if let Some(fmt_str) = fmt_val.text {
            let mut result = fmt_str;
            for (idx, item) in rhs_items.iter().enumerate() {
                if let Some(ref rep) = item.text {
                    let placeholder = format!("{{{idx}}}");
                    if result.contains(&placeholder) && result.len() + rep.len() <= 16_384 {
                        result = result.replace(&placeholder, rep);
                    }
                }
            }
            graph.unfolded_snippets.push(result.clone());
            let mut ev = EvalVal::literal(result);
            ev.obfuscations = fmt_val.obfuscations;
            ev.push_obf(ObfuscationKind::FormatOperator);
            return ev;
        }
    }
    lower_ps_node(children[0], src, None, None, false, visited, env, graph)
}

fn eval_ps_additive_expr(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    if node.named_child_count() == 1 {
        return lower_ps_node(
            node.named_child(0).unwrap(),
            src,
            None,
            None,
            false,
            visited,
            env,
            graph,
        );
    }
    let mut out = String::new();
    let mut obf = Vec::new();
    let mut all_text = true;
    let mut piece_count = 0usize;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let ev = lower_ps_node(child, src, None, None, false, visited, env, graph);
        for o in ev.obfuscations {
            if !obf.contains(&o) {
                obf.push(o);
            }
        }
        if let Some(t) = ev.text {
            if out.len() + t.len() <= 16_384 {
                out.push_str(&t);
                piece_count += 1;
            }
        } else {
            all_text = false;
        }
    }
    if all_text && piece_count >= 2 {
        if !obf.contains(&ObfuscationKind::StringConcat) {
            obf.push(ObfuscationKind::StringConcat);
        }
        EvalVal {
            text: Some(out),
            value_id: None,
            obfuscations: obf,
        }
    } else {
        EvalVal::dynamic(None)
    }
}

fn eval_ps_unary_op(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let raw = node_text(node, src);
    let low = raw.to_ascii_lowercase();
    // Unary `-join (...)`
    if low.trim_start().starts_with("-join") {
        let items = collect_ps_array_items(node, src, visited, env, graph);
        let mut joined = String::new();
        let mut obf = vec![ObfuscationKind::CharCodeJoin];
        for it in items {
            if let Some(t) = it.text {
                joined.push_str(&t);
            }
            for o in it.obfuscations {
                if !obf.contains(&o) {
                    obf.push(o);
                }
            }
        }
        return EvalVal {
            text: Some(joined),
            value_id: None,
            obfuscations: obf,
        };
    }
    let mut cursor = node.walk();
    let mut last = EvalVal::default();
    for child in node.named_children(&mut cursor) {
        last = lower_ps_node(child, src, None, None, false, visited, env, graph);
    }
    last
}

fn eval_ps_cast(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let raw = node_text(node, src);
    let low = raw.to_ascii_lowercase();
    if low.starts_with("[char]")
        || low.starts_with("[char[]]")
        || low.starts_with("[byte[]]")
        || low.starts_with("[system.byte[]]")
    {
        let inner = node
            .named_child(node.named_child_count().saturating_sub(1))
            .map(|c| collect_ps_array_items(c, src, visited, env, graph))
            .unwrap_or_default();
        let mut out = String::new();
        for item in inner {
            if let Some(ref t) = item.text
                && let Some(code) = parse_ps_int(t)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
            }
        }
        if !out.is_empty() {
            graph.unfolded_snippets.push(out.clone());
            let mut ev = EvalVal::literal(out);
            ev.push_obf(ObfuscationKind::CharCodeJoin);
            return ev;
        }
    }
    // Non-char casts like `[void](irm ... | iex)` or `[string](...)` must still evaluate their operand!
    if let Some(operand) = node.named_child(node.named_child_count().saturating_sub(1))
        && operand.kind() != "type_literal"
    {
        return lower_ps_node(operand, src, None, None, false, visited, env, graph);
    }
    EvalVal::default()
}

fn eval_ps_comparison_ops(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    let raw = node_text(node, src).to_ascii_lowercase();
    if raw.contains("-join") && children.len() >= 2 {
        let items = collect_ps_array_items(children[0], src, visited, env, graph);
        let sep = lower_ps_node(children[children.len() - 1], src, None, None, false, visited, env, graph)
            .text
            .unwrap_or_default();
        let parts: Vec<String> = items.into_iter().filter_map(|i| i.text).collect();
        let mut ev = EvalVal::literal(parts.join(&sep));
        ev.push_obf(ObfuscationKind::CharCodeJoin);
        return ev;
    }
    if raw.contains("-replace") && children.len() >= 2 {
        let lhs = lower_ps_node(children[0], src, None, None, false, visited, env, graph);
        let rhs_items = collect_ps_array_items(children[children.len() - 1], src, visited, env, graph);
        if let (Some(base), Some(old)) = (lhs.text, rhs_items.first().and_then(|v| v.text.as_deref())) {
            let new = rhs_items.get(1).and_then(|v| v.text.as_deref()).unwrap_or("");
            if !old.is_empty() {
                let mut ev = EvalVal::literal(base.replace(old, new));
                ev.push_obf(ObfuscationKind::StringReplace);
                return ev;
            }
        }
    }
    EvalVal::default()
}

fn eval_ps_array_or_single(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    if node.named_child_count() == 1 {
        return lower_ps_node(
            node.named_child(0).unwrap(),
            src,
            None,
            None,
            false,
            visited,
            env,
            graph,
        );
    }
    let items = collect_ps_array_items(node, src, visited, env, graph);
    let mut obf = Vec::new();
    let mut pieces = Vec::new();
    for it in items {
        for o in it.obfuscations {
            if !obf.contains(&o) {
                obf.push(o);
            }
        }
        if let Some(t) = it.text {
            pieces.push(t);
        }
    }
    EvalVal {
        text: Some(pieces.join(",")),
        value_id: None,
        obfuscations: obf,
    }
}

/// Evaluates `((0x69, 0x72, ...) | % { [char]$_ })` and `(... | % { [char]($_ -bxor 0x42) })`.
fn try_eval_ps_foreach_chars(
    stage: Node<'_>,
    src: &[u8],
    upstream: &EvalVal,
    _visited: &mut usize,
    _env: &mut EvalEnv,
    _graph: &mut BehaviorGraph,
) -> Option<EvalVal> {
    let raw = node_text(stage, src);
    let low = raw.to_ascii_lowercase();
    if !(low.starts_with('%') || low.starts_with("foreach")) || !low.contains("[char]") {
        return None;
    }
    let csv = upstream.text.as_deref()?;
    // Optional `-bxor <key>`
    let xor_key: u32 = if let Some(pos) = low.find("-bxor") {
        let rest = low[pos + 5..].trim();
        let tok = rest
            .split(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or("");
        parse_ps_int(tok).unwrap_or(0)
    } else {
        0
    };
    let mut out = String::new();
    for part in csv.split(',') {
        let code = parse_ps_int(part.trim())? ^ xor_key;
        out.push(char::from_u32(code)?);
    }
    if out.is_empty() {
        return None;
    }
    let mut ev = EvalVal::literal(out);
    ev.push_obf(ObfuscationKind::CharCodeJoin);
    Some(ev)
}

fn collect_ps_array_items(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> Vec<EvalVal> {
    let mut items = Vec::new();
    collect_ps_array_rec(node, src, visited, env, graph, &mut items);
    items
}

fn collect_ps_array_rec(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
    out: &mut Vec<EvalVal>,
) {
    if out.len() >= 1024 || !env.enter_ast(graph) {
        return;
    }
    if node.kind() == "array_literal_expression" && node.named_child_count() > 1 {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            out.push(lower_ps_node(child, src, None, None, false, visited, env, graph));
        }
        env.leave_ast();
        return;
    }
    // PowerShell `@('a', 'b', 'c')` array_expression -> recurse into inner statement_list.
    // Multi-stage pipelines (`(43,48,...) | % { [char]($_ -bxor 0x42) }`) must be lowered
    // intact via `lower_ps_node` so pipeline transforms like `ForEach-Object` execute!
    if matches!(node.kind(), "array_expression" | "statement_list")
        || (matches!(node.kind(), "pipeline" | "pipeline_chain") && node.named_child_count() == 1)
    {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            collect_ps_array_rec(child, src, visited, env, graph, out);
        }
        env.leave_ast();
        return;
    }
    if node.named_child_count() == 1
        && !matches!(
            node.kind(),
            "string_literal" | "cast_expression" | "invokation_expression" | "command"
        )
    {
        collect_ps_array_rec(node.named_child(0).unwrap(), src, visited, env, graph, out);
        env.leave_ast();
        return;
    }
    out.push(lower_ps_node(node, src, None, None, false, visited, env, graph));
    env.leave_ast();
}

fn collect_argument_expressions<'a>(arg_list: &Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut cursor = arg_list.walk();
    for child in arg_list.named_children(&mut cursor) {
        if child.kind() == "argument_expression_list" {
            let mut ic = child.walk();
            for arg in child.named_children(&mut ic) {
                out.push(arg);
            }
        } else {
            out.push(child);
        }
    }
    out
}

fn eval_ps_string(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let raw = node_text(node, src);
    let is_single = raw.starts_with('\'');
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(&raw);
    if is_single {
        return EvalVal::literal(inner.replace("''", "'"));
    }

    // MR-34: Evaluate embedded `$(...)` subexpressions and `$var` expansions inside PowerShell
    // double-quoted strings (`iex "& { $(irm ...) } -Silent"`, `iex "$(irm ...)"`, `iex "$s"`)
    // so downstream `iex` inherits any upstream `Fetch` / `Decode` `ValueId`!
    let mut embedded_vids: Vec<ValueId> = Vec::new();
    let mut embedded_obf: Vec<ObfuscationKind> = Vec::new();
    collect_ps_embedded_values(
        node,
        src,
        visited,
        env,
        graph,
        &mut embedded_vids,
        &mut embedded_obf,
    );

    let (cleaned, had_bt) = strip_ps_backticks(inner);
    let (expanded, var_vids, var_obf) = expand_ps_double_quoted_vars(&cleaned, env);
    for v in var_vids {
        if !embedded_vids.contains(&v) {
            embedded_vids.push(v);
        }
    }
    for o in var_obf {
        if !embedded_obf.contains(&o) {
            embedded_obf.push(o);
        }
    }
    if had_bt && !embedded_obf.contains(&ObfuscationKind::BacktickEscape) {
        embedded_obf.push(ObfuscationKind::BacktickEscape);
    }

    let merged_vid = graph.merge_values(&embedded_vids);
    EvalVal {
        text: Some(expanded),
        value_id: merged_vid,
        obfuscations: embedded_obf,
    }
}

fn collect_ps_embedded_values(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
    vids: &mut Vec<ValueId>,
    obf: &mut Vec<ObfuscationKind>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "sub_expression" | "variable" => {
                let ev = lower_ps_node(child, src, None, None, false, visited, env, graph);
                if let Some(v) = ev.value_id
                    && !vids.contains(&v)
                {
                    vids.push(v);
                }
                for o in ev.obfuscations {
                    if !obf.contains(&o) {
                        obf.push(o);
                    }
                }
            }
            _ => {
                if child.named_child_count() > 0 {
                    collect_ps_embedded_values(child, src, visited, env, graph, vids, obf);
                }
            }
        }
    }
}

fn expand_ps_double_quoted_vars(
    s: &str,
    env: &EvalEnv,
) -> (String, Vec<ValueId>, Vec<ObfuscationKind>) {
    if !s.contains('$') {
        return (s.to_string(), Vec::new(), Vec::new());
    }
    let mut out = String::with_capacity(s.len());
    let mut vids = Vec::new();
    let mut obf = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && i + 1 < b.len() {
            if b[i + 1] == b'{'
                && let Some(rel_end) = s[i + 2..].find('}')
            {
                let name = &s[i + 2..i + 2 + rel_end];
                if let Some(bound) = env.get_var(name) {
                    if let Some(v) = bound.value_id
                        && !vids.contains(&v)
                    {
                        vids.push(v);
                    }
                    for &o in &bound.obfuscations {
                        if !obf.contains(&o) {
                            obf.push(o);
                        }
                    }
                    if let Some(val) = bound.text.as_deref() {
                        out.push_str(val);
                        i += rel_end + 3;
                        continue;
                    }
                }
            } else if b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_' {
                let start = i + 1;
                let mut end = start;
                while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
                    end += 1;
                }
                let name = &s[start..end];
                if let Some(bound) = env.get_var(name) {
                    if let Some(v) = bound.value_id
                        && !vids.contains(&v)
                    {
                        vids.push(v);
                    }
                    for &o in &bound.obfuscations {
                        if !obf.contains(&o) {
                            obf.push(o);
                        }
                    }
                    if let Some(val) = bound.text.as_deref() {
                        out.push_str(val);
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, vids, obf)
}

fn strip_ps_backticks(s: &str) -> (String, bool) {
    if !s.contains('`') {
        return (s.to_string(), false);
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    let mut stripped = false;
    while i < b.len() {
        if b[i] == b'`' && i + 1 < b.len() {
            let next = b[i + 1];
            if next.is_ascii_alphanumeric() || matches!(next, b'-' | b'/' | b':' | b'.' | b'_') {
                // Keep real PS escape sequences (`n`, `r`, `t`) only if not mid-word? Actually
                // in `i`r`m` / `i`n`voke`, backtick before `n`/`r`/`t` inside a word is obfuscation.
                stripped = true;
                out.push(next as char);
                i += 2;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, stripped)
}

fn extract_ps_var_name(node: Node<'_>, src: &[u8]) -> String {
    let raw = node_text(node, src);
    raw.trim()
        .trim_start_matches('$')
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase()
}

fn parse_ps_int(s: &str) -> Option<u32> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn node_text(node: Node<'_>, src: &[u8]) -> String {
    node.utf8_text(src).unwrap_or("").to_string()
}
