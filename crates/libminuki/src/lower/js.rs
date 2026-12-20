//! Optional `tree-sitter-javascript` CST evaluator and lowerer into [`BehaviorGraph`].
//!
//! Enabled via default Cargo feature `js` (so GitHub Action / CLI catch obfuscated JS snippets
//! like `const a = "cur"+"l"; require("child_process").execSync(a + b)` while Graphein can opt
//! out with `default-features = false`).

use tree_sitter::{Node, Tree};

use crate::base64::decode_utf8_base64;
use crate::ir::{BehaviorGraph, EffectKind, ExecTarget, FetchSource};
use crate::lower::{EvalEnv, EvalVal, lower_text_with_grammar};
use crate::parse::{Grammar, MAX_AST_NODES};
use crate::types::{ObfuscationKind, Uncertainty};
use crate::urls::extract_urls;

pub(crate) fn lower_js_tree(
    src_str: &str,
    tree: &Tree,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) {
    let mut visited = 0usize;
    walk_js_node(tree.root_node(), src_str.as_bytes(), &mut visited, env, graph);
}

fn walk_js_node(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    *visited += 1;
    if *visited > MAX_AST_NODES || !env.tick(graph) || !env.enter_ast(graph) {
        graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        return EvalVal::dynamic(None);
    }
    let res = walk_js_node_inner(node, src, visited, env, graph);
    env.leave_ast();
    res
}

fn walk_js_node_inner(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {

    match node.kind() {
        "program" | "statement_block" | "expression_statement" | "lexical_declaration"
        | "variable_declaration" => {
            let mut cursor = node.walk();
            let mut last = EvalVal::default();
            for child in node.named_children(&mut cursor) {
                last = walk_js_node(child, src, visited, env, graph);
            }
            last
        }

        "variable_declarator" => {
            if let Some(name) = node.child_by_field_name("name") {
                let val = node
                    .child_by_field_name("value")
                    .map(|v| walk_js_node(v, src, visited, env, graph))
                    .unwrap_or_default();
                env.set_var(&node_text(name, src), val.clone(), graph);
                return val;
            }
            EvalVal::default()
        }

        "assignment_expression" => {
            if let Some(left) = node.child_by_field_name("left")
                && left.kind() == "identifier"
            {
                let val = node
                    .child_by_field_name("right")
                    .map(|v| walk_js_node(v, src, visited, env, graph))
                    .unwrap_or_default();
                env.set_var(&node_text(left, src), val.clone(), graph);
                return val;
            }
            EvalVal::default()
        }

        "string" => {
            let raw = node_text(node, src);
            let inner = raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(&raw);
            EvalVal::literal(inner)
        }

        "template_string" => {
            let mut out = String::new();
            let mut obf = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "template_substitution" {
                    if let Some(inner) = child.named_child(0) {
                        let ev = walk_js_node(inner, src, visited, env, graph);
                        if let Some(t) = ev.text {
                            out.push_str(&t);
                        }
                        for o in ev.obfuscations {
                            if !obf.contains(&o) {
                                obf.push(o);
                            }
                        }
                    }
                } else {
                    out.push_str(&node_text(child, src));
                }
            }
            EvalVal {
                text: Some(out),
                value_id: None,
                obfuscations: obf,
            }
        }

        "identifier" => {
            let name = node_text(node, src);
            if let Some(bound) = env.get_var(&name).cloned() {
                let mut ev = bound;
                ev.push_obf(ObfuscationKind::VariableFold);
                ev
            } else {
                EvalVal::dynamic(None)
            }
        }

        "binary_expression" => {
            if let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lv = walk_js_node(l, src, visited, env, graph);
                let rv = walk_js_node(r, src, visited, env, graph);
                if let (Some(lt), Some(rt)) = (lv.text, rv.text)
                    && lt.len() + rt.len() <= 16_384
                {
                    let mut obf = lv.obfuscations;
                    for o in rv.obfuscations {
                        if !obf.contains(&o) {
                            obf.push(o);
                        }
                    }
                    if !obf.contains(&ObfuscationKind::StringConcat) {
                        obf.push(ObfuscationKind::StringConcat);
                    }
                    return EvalVal {
                        text: Some(format!("{lt}{rt}")),
                        value_id: None,
                        obfuscations: obf,
                    };
                }
            }
            EvalVal::dynamic(None)
        }

        "call_expression" => eval_js_call(node, src, visited, env, graph),

        _ => {
            let mut cursor = node.walk();
            let mut last = EvalVal::default();
            for child in node.named_children(&mut cursor) {
                last = walk_js_node(child, src, visited, env, graph);
            }
            last
        }
    }
}

fn eval_js_call(
    node: Node<'_>,
    src: &[u8],
    visited: &mut usize,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> EvalVal {
    let Some(func_node) = node.child_by_field_name("function") else {
        return EvalVal::default();
    };
    let func_raw = node_text(func_node, src);
    let func_low = func_raw.to_ascii_lowercase();

    let mut args = Vec::new();
    if let Some(arg_list) = node.child_by_field_name("arguments") {
        let mut cursor = arg_list.walk();
        for arg in arg_list.named_children(&mut cursor) {
            args.push(walk_js_node(arg, src, visited, env, graph));
        }
    }

    // 1. `atob("...")` or `Buffer.from("...", "base64").toString()`
    if func_low == "atob" {
        if let Some(b64) = args.first().and_then(|a| a.text.as_deref()) {
            if let Some(decoded) = decode_utf8_base64(b64, 32_768) {
                let mut ev = EvalVal::literal(decoded.clone());
                ev.push_obf(ObfuscationKind::Base64Decode);
                graph.record_obfuscation(ObfuscationKind::Base64Decode);
                graph.record_decoded_payload(decoded);
                return ev;
            }
        }
    }
    if func_low.ends_with(".tostring") && func_node.kind() == "member_expression" {
        if let Some(obj) = func_node.child_by_field_name("object") {
            return walk_js_node(obj, src, visited, env, graph);
        }
    }
    if func_low == "buffer.from"
        && args.len() >= 2
        && args[1]
            .text
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case("base64"))
        && let Some(b64) = args[0].text.as_deref()
    {
        if let Some(decoded) = decode_utf8_base64(b64, 32_768) {
            let mut ev = EvalVal::literal(decoded.clone());
            ev.push_obf(ObfuscationKind::Base64Decode);
            graph.record_obfuscation(ObfuscationKind::Base64Decode);
            graph.record_decoded_payload(decoded);
            return ev;
        }
    }

    // 2. `String.fromCharCode(99, 117, 114, 108)`
    if func_low == "string.fromcharcode" {
        if let Some(arg_list) = node.child_by_field_name("arguments") {
            let mut out = String::new();
            let mut cursor = arg_list.walk();
            for arg in arg_list.named_children(&mut cursor) {
                if let Ok(code) = node_text(arg, src).trim().parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            if !out.is_empty() {
                let mut ev = EvalVal::literal(out);
                ev.push_obf(ObfuscationKind::CharCodeJoin);
                return ev;
            }
        }
    }

    // 3. `fetch(url)` / `http.get(url)` / `https.get(url)`
    if matches!(func_low.as_str(), "fetch" | "http.get" | "https.get") {
        let mut obf = Vec::new();
        for a in &args {
            for o in &a.obfuscations {
                if !obf.contains(o) {
                    obf.push(*o);
                }
            }
        }
        let url_arg = args.first().and_then(|a| a.text.as_deref()).unwrap_or("");
        let urls = extract_urls(url_arg);
        let vid = graph.alloc_value();
        for u in &urls {
            graph.add_effect(
                EffectKind::Fetch {
                    source: FetchSource::Url(u.clone()),
                    output: vid,
                    tool: format!("js {func_low}"),
                },
                obf.clone(),
            );
        }
        return EvalVal {
            text: None,
            value_id: Some(vid),
            obfuscations: obf,
        };
    }

    // 4. `require("child_process").execSync(cmd)` / `exec(cmd)` / `spawnSync(cmd)`
    let is_child_proc_exec = func_low.ends_with(".execsync")
        || func_low.ends_with(".exec")
        || func_low.ends_with(".spawnsync")
        || func_low.ends_with(".spawn")
        || matches!(func_low.as_str(), "execsync" | "exec");
    if is_child_proc_exec
        && let Some(first) = args.first()
    {
        for o in &first.obfuscations {
            graph.record_obfuscation(*o);
        }
        if let Some(ref cmd_text) = first.text {
            graph.unfolded_snippets.push(cmd_text.clone());
            let prev_obf = env.inherited_obf.clone();
            for &o in &first.obfuscations {
                if !env.inherited_obf.contains(&o) {
                    env.inherited_obf.push(o);
                }
            }
            let g = if cmd_text.to_ascii_lowercase().contains("powershell")
                || cmd_text.to_ascii_lowercase().contains("irm ")
            {
                Grammar::PowerShell
            } else {
                Grammar::Bash
            };
            lower_text_with_grammar(cmd_text, g, env, graph);
            env.inherited_obf = prev_obf;
        } else if let Some(vid) = first.value_id {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Value(vid),
                    interpreter: "node child_process".into(),
                },
                first.obfuscations.clone(),
            );
        }
        return EvalVal::default();
    }

    // 5. `eval(...)` / `Function(...)`
    if matches!(func_low.as_str(), "eval" | "function") {
        if let Some(first) = args.first() {
            if let Some(vid) = first.value_id {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Value(vid),
                        interpreter: "js eval".into(),
                    },
                    first.obfuscations.clone(),
                );
            } else if let Some(ref code) = first.text {
                for o in &first.obfuscations {
                    graph.record_obfuscation(*o);
                }
                lower_text_with_grammar(code, Grammar::JavaScript, env, graph);
            } else {
                // Opaque dynamic `eval(...)` -> record Uncertainty so Tier 2 Wasm sandbox can inspect it!
                graph.record_uncertainty(Uncertainty::UnresolvedDynamicTarget {
                    interpreter: "js eval".into(),
                });
            }
        }
        return EvalVal::default();
    }

    // Handle chained `fetch(...).then(...eval)`
    if func_low.ends_with(".then") && func_node.kind() == "member_expression" {
        if let Some(obj) = func_node.child_by_field_name("object") {
            let upstream = walk_js_node(obj, src, visited, env, graph);
            let raw_args = node
                .child_by_field_name("arguments")
                .map(|a| node_text(a, src).to_ascii_lowercase())
                .unwrap_or_default();
            if let Some(vid) = upstream.value_id
                && (raw_args.contains("eval") || raw_args.contains("function("))
            {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Value(vid),
                        interpreter: "js eval".into(),
                    },
                    upstream.obfuscations.clone(),
                );
            }
            return upstream;
        }
    }

    EvalVal::default()
}

fn node_text(node: Node<'_>, src: &[u8]) -> String {
    node.utf8_text(src).unwrap_or("").to_string()
}
