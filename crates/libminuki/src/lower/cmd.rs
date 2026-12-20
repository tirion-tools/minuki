//! Lowering for Windows `cmd.exe` commands parsed by [`crate::parse::cmd`].

use crate::ir::BehaviorGraph;
use crate::lower::{EvalEnv, EvalVal, SimpleCmd, lower_simple_command, lower_text_with_grammar};
use crate::parse::{Grammar, cmd::CmdScript};

pub(crate) fn lower_cmd_script(
    script: &CmdScript,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) {
    if script.budget_exceeded {
        graph.record_uncertainty(crate::types::Uncertainty::EvalBudgetExceeded);
    }
    let mut pipe_val = None;
    let mut pipe_text = None;

    for cmd in &script.commands {
        if cmd.tokens.is_empty() {
            pipe_val = None;
            pipe_text = None;
            continue;
        }
        let mut cmd_obf = cmd.obfuscations.clone();
        for &o in &script.obfuscations {
            if matches!(
                o,
                crate::types::ObfuscationKind::EnvVarSlice
                    | crate::types::ObfuscationKind::VariableFold
            ) && !cmd_obf.contains(&o)
            {
                cmd_obf.push(o);
            }
        }
        // If caret/var unfolding produced a PowerShell subexpression command (`iex (irm ...)`),
        // hand it to the PowerShell AST lowerer so parenthesized pipelines link accurately!
        let head_low = cmd.tokens[0].to_ascii_lowercase();
        if matches!(
            head_low.as_str(),
            "iex" | "invoke-expression" | "irm" | "invoke-restmethod" | "iwr" | "invoke-webrequest"
        ) && cmd.tokens.iter().any(|t| t.contains('('))
        {
            let prev_obf = env.inherited_obf.clone();
            for &o in &cmd_obf {
                if !env.inherited_obf.contains(&o) {
                    env.inherited_obf.push(o);
                }
            }
            let joined = cmd.tokens.join(" ");
            lower_text_with_grammar(&joined, Grammar::PowerShell, env, graph);
            env.inherited_obf = prev_obf;
            pipe_val = None;
            pipe_text = None;
            continue;
        }
        let simple = SimpleCmd {
            name: cmd.tokens[0].clone(),
            args: cmd.tokens[1..]
                .iter()
                .map(|t| EvalVal::literal(t.clone()))
                .collect(),
            stdin_val: pipe_val,
            stdin_text: pipe_text,
            redirect_out: cmd.redirect_out.clone(),
            redirect_in: None,
            obfuscations: cmd_obf,
            ps_call_operator: false,
            piped_out: cmd.piped_to_next,
        };
        let (out_val, out_text) = lower_simple_command(simple, env, graph);
        if cmd.piped_to_next {
            pipe_val = out_val;
            pipe_text = out_text;
        } else {
            pipe_val = None;
            pipe_text = None;
        }
    }
}
