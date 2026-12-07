# XiaoLing Assistant V7.0 — Open-Source Personal AI Agent OS

**Delegable · Auditable · On-Device + Cloud Hybrid · Zero Third-Party Go Dependencies**

> Chinese Documentation (中文完整文档): [README.md](./README.md) | [Architecture Deep Dive](./docs/02_ARCHITECTURE_DEEP_DIVE.md) | [Secondary Development Guide](./docs/04_SECONDARY_DEVELOPMENT_GUIDE.md)

## Overview

**XiaoLing Assistant (小灵助理 V7.0)** is a full-stack, sovereign personal AI Agent Operating System designed to run natively on Android (`arm64-v8a` embedded daemon + WebView + offline Sherpa-ONNX streaming ASR) as well as macOS, Linux, and Windows desktops.

Inspired by **Grok Bot** (live bilingual intelligence, multi-specialist deep research) and **Meta Muse** (long-term memory sovereignty, multi-day companion journeys, on-device voice), XiaoLing upgrades the traditional blocking chat box into a **non-blocking asynchronous delegation runtime**:

- **Zero-Dependency Go 1.24 Microkernel (`cmd/musegrokd`, 15 `internal/` packages)**: Built strictly on the Go standard library (`CGO_ENABLED=0`) for instant cross-compilation and zero supply-chain bloat.
- **12-State Durable DAG Run Engine (`internal/runtime`)**: Supports `CREATED`, `PLANNING`, `QUEUED`, `RUNNING`, `WAIT_APPROVAL`, `WAIT_EXTERNAL`, `PAUSED`, `VERIFYING`, `SUCCEEDED`, `PARTIAL`, `UNKNOWN`, and `FAILED` with CAS version checks and crash recovery.
- **Deterministic `L0–L4` Policy Gate & Cryptographic Approval (`internal/policy`)**: Outbound sends (`L3`) require explicit approval bound to a canonical `SHA-256 proposal_hash`, `revision`, and single-use `nonce` (`409 APPROVAL_MISMATCH` on parameter drift). Post-submit timeouts enter `UNKNOWN` for outbox receipt reconciliation instead of blind duplicate retries.
- **Sovereign Workspace Isolation & AES-256-GCM Credential Vault (`internal/store`, `internal/vault`)**: Strict `personal` / `work` workspace isolation, candidate memory confirmation queue, `<untrusted_data>` prompt-injection tainting, outbound DLP secret blocking, and a 1-tap Global Emergency Kill Switch.
- **Real OpenXML Deliverables (`internal/artifacts`)**: Generates structurally verified `.docx`, multi-sheet `.xlsx` (with `SUM` verification), `.pptx`, `.pdf`, `.csv`, and `.html` reports with expiring download tickets.
- **5-Protocol Model Router & Atomic Parent-Child Budget Ledger (`internal/router`)**: Supports OpenAI-compatible, Anthropic Claude, Google Gemini, OpenClaw WS v3, and local endpoints, with strict `BYOK` billing isolation and CGNAT/private-IP SSRF protection.

## Quick Start (30 Seconds)

### Run on macOS / Linux / Windows Desktop
```bash
make run
# Open http://127.0.0.1:18765 in your browser
```

### Run Unit Tests & 36-Gate Acceptance / Red-Team Suite
```bash
make test
make qa-suite
```

### Build Android Native APK
```bash
make apk
# Output: dist/XiaoLing_v7.0_release.apk (falls back to debug signing automatically if no custom keystore is configured)
```

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
