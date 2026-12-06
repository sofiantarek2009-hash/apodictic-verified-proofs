//! Public pure-Rust verification harness for Apodictic v3.11.0.
//! Zero external dependencies; mirrors core fail-closed bounds without exposing proprietary IP.

pub mod bug_checker;

pub const MAX_PG_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB fail-closed cap

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrameError {
    TruncatedHeader,
    InvalidLength(u32),
    FrameTooLarge(usize),
    TruncatedPayload { expected: usize, actual: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgWireFrame<'a> {
    pub tag: u8,
    pub payload: &'a [u8],
}

/// Parses a single PostgreSQL v3.0 frontend/backend message frame with fail-closed 16 MiB cap.
pub fn parse_pg_wire_frame(buf: &[u8]) -> Result<(PgWireFrame<'_>, &[u8]), WireFrameError> {
    if buf.len() < 5 {
        return Err(WireFrameError::TruncatedHeader);
    }
    let tag = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if len < 4 {
        return Err(WireFrameError::InvalidLength(len));
    }
    let total_len = 1usize + (len as usize);
    if total_len > MAX_PG_WIRE_FRAME_BYTES {
        return Err(WireFrameError::FrameTooLarge(total_len));
    }
    if buf.len() < total_len {
        return Err(WireFrameError::TruncatedPayload {
            expected: total_len,
            actual: buf.len(),
        });
    }
    Ok((
        PgWireFrame {
            tag,
            payload: &buf[5..total_len],
        },
        &buf[total_len..],
    ))
}

/// Verifies integer minor-unit double-entry conservation and reserve-floor solvency.
pub fn verify_ledger_invariant(
    debit_minor: i128,
    credit_minor: i128,
    current_balance_minor: i128,
    min_reserve_minor: i128,
    max_autonomous_minor: i128,
    cfo_signed: bool,
) -> Result<(), &'static str> {
    if debit_minor < 0 || credit_minor < 0 {
        return Err("NEGATIVE_AMOUNT_UNSAT");
    }
    if debit_minor != credit_minor {
        return Err("DOUBLE_ENTRY_IMBALANCE_UNSAT");
    }
    if debit_minor > max_autonomous_minor && !cfo_signed {
        return Err("AUTONOMOUS_CAP_EXCEEDED_HITL_REQUIRED");
    }
    if current_balance_minor - debit_minor < min_reserve_minor {
        return Err("RESERVE_FLOOR_BREACH_UNSAT");
    }
    Ok(())
}

/// Deterministic FNV-1a 64-bit domain-separated hash for lightweight public Merkle tree checks.
pub fn domain_hash(prefix: u8, data: &[u8]) -> [u8; 8] {
    let mut hash: u64 = 0xcbf29ce484222325;
    hash ^= prefix as u64;
    hash = hash.wrapping_mul(0x100000001b3);
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash.to_be_bytes()
}

pub fn hash_leaf(data: &[u8]) -> [u8; 8] {
    domain_hash(0x00, data)
}

pub fn hash_node(left: &[u8; 8], right: &[u8; 8]) -> [u8; 8] {
    let mut combined = [0u8; 16];
    combined[..8].copy_from_slice(left);
    combined[8..].copy_from_slice(right);
    domain_hash(0x01, &combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_valid_query_parses_cleanly() {
        let sql = b"SELECT 1;\0";
        let len = (4 + sql.len()) as u32;
        let mut frame = vec![b'Q'];
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(sql);
        let (parsed, rest) = parse_pg_wire_frame(&frame).expect("valid query frame");
        assert_eq!(parsed.tag, b'Q');
        assert_eq!(parsed.payload, sql);
        assert!(rest.is_empty());
    }

    #[test]
    fn wire_frame_rejects_oversized_16mib_and_malformed_lengths() {
        let mut oversized = vec![b'Q'];
        oversized.extend_from_slice(&((MAX_PG_WIRE_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert_eq!(
            parse_pg_wire_frame(&oversized),
            Err(WireFrameError::FrameTooLarge(MAX_PG_WIRE_FRAME_BYTES + 2))
        );

        let malformed = [b'Q', 0, 0, 0, 3];
        assert_eq!(
            parse_pg_wire_frame(&malformed),
            Err(WireFrameError::InvalidLength(3))
        );
    }

    #[test]
    fn ledger_invariant_enforces_conservation_solvency_and_hitl() {
        assert!(verify_ledger_invariant(7000, 7000, 60000, 25000, 50000, false).is_ok());
        assert_eq!(
            verify_ledger_invariant(7000, 6900, 60000, 25000, 50000, false),
            Err("DOUBLE_ENTRY_IMBALANCE_UNSAT")
        );
        assert_eq!(
            verify_ledger_invariant(40000, 40000, 60000, 25000, 50000, false),
            Err("RESERVE_FLOOR_BREACH_UNSAT")
        );
        assert_eq!(
            verify_ledger_invariant(55000, 55000, 200000, 25000, 50000, false),
            Err("AUTONOMOUS_CAP_EXCEEDED_HITL_REQUIRED")
        );
        assert!(verify_ledger_invariant(55000, 55000, 200000, 25000, 50000, true).is_ok());
    }

    #[test]
    fn merkle_domain_separation_prevents_second_preimage() {
        let l1 = hash_leaf(b"tx_1");
        let l2 = hash_leaf(b"tx_2");
        let root = hash_node(&l1, &l2);
        let mut combined = Vec::new();
        combined.extend_from_slice(&l1);
        combined.extend_from_slice(&l2);
        assert_ne!(root, hash_leaf(&combined));
    }
}
