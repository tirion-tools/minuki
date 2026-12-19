use std::time::Instant;

use libminuki::{inspect, inspect_document};

/// Deterministic xorshift64 PRNG so fuzz-smoke runs are 100% reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        (self.next_u64() as usize) % max.max(1)
    }
}

#[test]
fn adversarial_pathological_inputs_never_panic_or_hang() {
    let pathological = [
        // Exponential variable expansion attempt
        "$a=\"AAAAAAAAAA\"; $a+=$a; $a+=$a; $a+=$a; $a+=$a; $a+=$a; $a+=$a; iex $a$a$a$a$a$a$a$a",
        // Deeply nested parens and quotes
        &format!("{}{}{}", "(".repeat(2000), "\"a\"+\"b\"", ")".repeat(2000)),
        // Massive format placeholder expansion attempt
        &format!(
            "\"{}\" -f \"{}\"",
            "{0}".repeat(500),
            "X".repeat(500)
        ),
        // Thousands of backticks and carets
        &"i`^`^e`^`^x ".repeat(1000),
        // Thousands of dollar signs and braces
        &"${a}${'\\x41'}".repeat(1000),
        // Huge fake Base64
        &format!("powershell -enc {}", "A".repeat(40_000)),
        // Huge char array
        &format!("[char[]]@({})", "65,".repeat(1000)),
        // Unclosed quotes & UTF-8 multibyte edge cases
        "\"'```$'\\x\\u\u{202e}\u{200b}🦀аеорсух",
        // Massive pipe chain
        &"echo a | base64 -d | rev | ".repeat(500),
        // Massive cmd env slices
        &"%COMSPEC:~-999999,999999%%COMSPEC:~0,1%".repeat(500),
    ];

    let limit_ms: u128 = if cfg!(debug_assertions) { 2_000 } else { 500 };
    for (idx, sample) in pathological.iter().enumerate() {
        let start = Instant::now();
        let _ = inspect(sample);
        let _ = inspect_document(sample);
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < limit_ms,
            "pathological case #{idx} took too long: {elapsed:?} (limit {limit_ms}ms)"
        );
    }
}

#[test]
fn deterministic_mutated_fuzz_smoke_2000_cases() {
    let alphabet = [
        "iex", "irm", "curl", "bash", "sh", "mshta", "powershell", "-enc", "-f", "-join",
        ".Replace(", "[char]", "[char[]]", "FromBase64String(", "base64 -d", "| rev", "set ",
        "%COMSPEC:~0,3%", "$a=", "http://", "\"", "'", "`", "^", "\\", "(", ")", "{0}", "{1}",
        "$'\\x63'", "\u{200b}", "\u{202e}", "\u{043e}", "```", "\n", ";", "|", "+", ",", " ",
    ];

    let mut rng = Rng(0xC0DE_5AFE_1234_5678);
    let mut buf = String::with_capacity(512);

    for _ in 0..2000 {
        buf.clear();
        let pieces = 1 + rng.next_usize(32);
        for _ in 0..pieces {
            buf.push_str(alphabet[rng.next_usize(alphabet.len())]);
        }
        let r1 = inspect(&buf);
        let r2 = inspect_document(&buf);
        assert!(r1.rounds <= 8);
        assert!(r2.rounds <= 8);
    }
}
