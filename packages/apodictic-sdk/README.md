# `apodictic-sdk` (v3.11.1)

Pre-commit formal verification & Zero-PII symbolic gateway SDK for AI agents writing to PostgreSQL, Odoo 18–20 (`/json/2/` Bearer API & `/mcp`), Stripe, and enterprise ledgers.

Runs **100% locally with zero Python required** via bundled Microsoft **Z3 5.4.1 WebAssembly** (`z3-solver`), **WASM PostgreSQL 18.7** (`@electric-sql/pglite`), and SQLite WAL persistence — or seamlessly delegates to Python Z3 5.4.1 (`engine: 'auto'`), the native Rust kernel (`engine: 'rust'`), or HTTPS (`/api/v1/enclave`).

### What's New in v3.11.1
- **Single-Use `tx_digest`-Bound Ed25519 Approval Enforcement**: Exported `computeApprovalTxDigest`, `signEd25519ApprovalToken`, and `verifyEd25519ApprovalToken`, added `approvalPublicKeyPem` / `requireEd25519Approval` to `SymbolicGateway`, and enforced fail-closed rejection of unsigned client `cfoSigned` booleans across remote endpoints and cryptographic enclaves.
- **Standalone Python & WASM Obfuscation Hardening (`v3.10.1+`)**: Recursive-descent SQL constant evaluation in WASM, comment-split SQL blocking (`DR/**/OP`), double-negation & negative literal clamping to `[0, max_safe_amount]`, **100/100** 1-shot guided counterfactual repair, and LangGraph / OpenAI Agents / Vercel AI / Schema Discovery subpath exports.

## Install

```bash
npm install apodictic-sdk
```

## Quick Start

```ts
import { SymbolicGateway } from 'apodictic-sdk';

const gw = new SymbolicGateway({
  posture: 'MODE_B_HYBRID', // or MODE_A_AIRGAP with { airgap: true }
  engine: 'auto',           // 'auto' | 'wasm' | 'python' | 'rust'
  endpoint: process.env.APODICTIC_ENDPOINT, // optional remote /api/v1/enclave URL
  forbidRawLiterals: true,
});

// 1. Strip spaced/hyphenated IBANs, Luhn PANs, tax IDs, emails, and secrets locally before LLM calls
const { sanitized } = gw.scrubSqlAst("PAY iban='DE89 3704 0044 0532 0130 00' amount=14200");

// 2. Verify proposed SQL mutation before commit (within autonomous cap)
const verdict = await gw.verifySql('UPDATE invoices SET total = 100 WHERE id = 1;', {
  amount: 100,
  currentBalance: 250000,
  minReserve: 50000,
  maxAutonomousLimit: 50000,
});

// 2b. High-value overrides > $50,000 require a single-use tx_digest-bound Ed25519 token
// minted via POST /api/apodictic/approvals or signEd25519ApprovalToken(...)
// (unsigned booleans are rejected fail-closed by hosted/proxy gateways).
// const override = await gw.verifySql(highValueSql, { amount: 90000, approvalToken });

if (!verdict.verified) throw new Error(`Blocked: ${verdict.reason}`);

// 3. Shadow-execute inside WASM Postgres 17 (ROLLBACK unconditionally) + Z3 proof
const shadow = await gw.shadowExecuteAndProve({
  sql: "UPDATE accounts SET balance = balance - 12500 WHERE id = 'acc_treasury';",
  accountId: 'acc_treasury',
});

// 4. Verify Odoo 19/20 JSON-2 & MCP scope invariants
const odooCheck = await gw.verifyMutation({
  sql: 'POST /json/2/account.move/button_draft',
  odoo: {
    model: 'account.move',
    method: 'button_draft',
    bearerScope: 'mcp',
    moveDate: '2026-09-01',
    hardLockDate: '2026-09-30',
    inalterableHash: '9f86d081884c7d65',
  },
});

await gw.close();
```
