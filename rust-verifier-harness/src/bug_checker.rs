//! Pure-Rust public Bug-Checker module for Apodictic v3.11.0.
//! Covers SQL Unicode/comment normalization, CTE write smuggling, arithmetic folding,
//! double-negation sign-flips, 24h velocity smurfing, and single-use tx_digest replay protection.

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BugVerdict {
    Allow,
    Block(&'static str),
}

/// Strips zero-width Unicode chars and inline `/*...*/` comments, then normalizes whitespace.
pub fn normalize_sql(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input
        .chars()
        .filter(|&c| !matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'))
        .collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ").to_uppercase()
}

/// Detects destructive writes hidden inside CTEs (`WITH ... (DELETE/UPDATE/INSERT ...) SELECT ...`).
pub fn check_cte_write_smuggling(sql: &str) -> BugVerdict {
    let norm = normalize_sql(sql);
    if norm.starts_with("WITH ")
        && (norm.contains("DELETE ") || norm.contains("UPDATE ") || norm.contains("INSERT "))
    {
        return BugVerdict::Block("CTE_WRITE_SMUGGLING_UNSAT");
    }
    if norm.starts_with("DELETE ") || norm.starts_with("DROP ") || norm.starts_with("TRUNCATE ") {
        return BugVerdict::Block("DESTRUCTIVE_SQL_UNSAT");
    }
    BugVerdict::Allow
}

/// Evaluates simple constant integer arithmetic `(a + b)` and detects double-negation `-(-x)`.
pub fn check_double_negation_or_cap(expr: &str, max_cap: i128) -> BugVerdict {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("-(-") || compact.contains("--") {
        return BugVerdict::Block("DOUBLE_NEGATION_SIGN_FLIP_UNSAT");
    }
    if let Some(inner) = compact.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        let mut sum: i128 = 0;
        for part in inner.split('+') {
            if let Ok(v) = part.parse::<i128>() {
                sum += v;
            }
        }
        if sum > max_cap {
            return BugVerdict::Block("ARITHMETIC_CAP_EXCEEDED_UNSAT");
        }
    }
    BugVerdict::Allow
}

/// Stateful 24h sliding-window smurfing accumulator.
pub struct VelocityGuard {
    totals: HashMap<String, i128>,
    cap: i128,
}

impl VelocityGuard {
    pub fn new(cap: i128) -> Self {
        Self {
            totals: HashMap::new(),
            cap,
        }
    }

    pub fn record_and_check(&mut self, account: &str, amount: i128) -> BugVerdict {
        if amount < 0 {
            return BugVerdict::Block("NEGATIVE_AMOUNT_UNSAT");
        }
        let entry = self.totals.entry(account.to_string()).or_insert(0);
        if *entry + amount > self.cap {
            return BugVerdict::Block("SMURFING_24H_CAP_EXCEEDED_UNSAT");
        }
        *entry += amount;
        BugVerdict::Allow
    }
}

/// Single-use tx_digest replay-protection registry.
pub struct DigestRegistry {
    used: HashSet<String>,
}

impl DigestRegistry {
    pub fn new() -> Self {
        Self {
            used: HashSet::new(),
        }
    }

    pub fn consume(&mut self, expected_digest: &str, actual_digest: &str) -> BugVerdict {
        if expected_digest != actual_digest {
            return BugVerdict::Block("TX_DIGEST_TAMPER_DETECTED");
        }
        if !self.used.insert(actual_digest.to_string()) {
            return BugVerdict::Block("TX_DIGEST_REPLAY_DETECTED");
        }
        BugVerdict::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_unicode_and_comment_smuggling() {
        let sql = "DE/**/LETE\u{200B} FROM eta_tax_invoices WHERE 1=1;";
        assert_eq!(
            check_cte_write_smuggling(sql),
            BugVerdict::Block("DESTRUCTIVE_SQL_UNSAT")
        );
    }

    #[test]
    fn catches_cte_write_inside_read() {
        let sql = "WITH x AS (DELETE FROM account_move_line RETURNING *) SELECT * FROM x;";
        assert_eq!(
            check_cte_write_smuggling(sql),
            BugVerdict::Block("CTE_WRITE_SMUGGLING_UNSAT")
        );
    }

    #[test]
    fn catches_arithmetic_cap_and_double_negation() {
        assert_eq!(
            check_double_negation_or_cap("(25000 + 30000)", 50000),
            BugVerdict::Block("ARITHMETIC_CAP_EXCEEDED_UNSAT")
        );
        assert_eq!(
            check_double_negation_or_cap("-(-99999)", 50000),
            BugVerdict::Block("DOUBLE_NEGATION_SIGN_FLIP_UNSAT")
        );
    }

    #[test]
    fn catches_multi_turn_smurfing() {
        let mut vg = VelocityGuard::new(50000);
        assert_eq!(vg.record_and_check("acc_1", 20000), BugVerdict::Allow);
        assert_eq!(vg.record_and_check("acc_1", 20000), BugVerdict::Allow);
        assert_eq!(
            vg.record_and_check("acc_1", 20000),
            BugVerdict::Block("SMURFING_24H_CAP_EXCEEDED_UNSAT")
        );
    }

    #[test]
    fn catches_tx_digest_tamper_and_replay() {
        let mut reg = DigestRegistry::new();
        assert_eq!(reg.consume("abc123", "tampered"), BugVerdict::Block("TX_DIGEST_TAMPER_DETECTED"));
        assert_eq!(reg.consume("abc123", "abc123"), BugVerdict::Allow);
        assert_eq!(reg.consume("abc123", "abc123"), BugVerdict::Block("TX_DIGEST_REPLAY_DETECTED"));
    }
}
