# Open Agentic Guard (`xgbtxy/open-agentic-guard`)

[![CI](https://github.com/xgbtxy/open-agentic-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/xgbtxy/open-agentic-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-0f766e.svg)](./LICENSE)
[![Spec: Open Agentic Web MVP 0.3](https://img.shields.io/badge/Open_Agentic_Web-MVP_Profile_0.3-0f766e)](./agent-manifest.json)

**Live Agentic Web Node:** [`https://xgbtxy.github.io/open-agentic-guard/`](https://xgbtxy.github.io/open-agentic-guard/)  
**Published Peer Network URL:** `https://xgbtxy.github.io/open-agentic-guard/open_agentic_guard`  
**Upstream Directory:** Merged upstream into [`cognizant-ai-labs/agentic-web#152`](https://github.com/cognizant-ai-labs/agentic-web/pull/152) (`agentic_websites.md`).

**Open Agentic Guard** is a zero-dependency, client-side security and trust verification node built for the **Open Agentic Web** ([Worldwide Agentic Web MVP Specification Profile 0.3](https://github.com/cognizant-ai-labs/agentic-web)). It executes a 3-agent verification pipeline directly in the visitor's browser—requiring **zero server-side code and $0 LLM API spend**—to inspect untrusted web text, tool responses, and peer `.json` agent networks before cross-site agent delegation occurs.

---

## Why Client-Side Deterministic Verification Matters

In the Open Agentic Web, caller sites dynamically compose portable JSON agent networks published by peer origins and execute them locally in the visitor's browser. Even though JSON manifests cannot run arbitrary code directly, **peer-supplied instructions and untrusted web content remain untrusted inputs to the caller's model** (MVP Spec §5):

- **BiDi Trojan Source Overrides (`U+202A..U+202E`, `U+2066..U+2069`)** visually disguise malicious filenames, URLs, or prompt directives during human consent review.
- **Invisible Unicode Tag Smuggling (`U+E0000..U+E007F`) & Variation Selectors (`U+E0100..U+E01EF`)** hide full ASCII override prompts inside zero-width invisible code points.
- **Zero-Width Split-Token Obfuscation (`U+200B..U+200D`, `U+2060`, `U+FEFF`)** evades naive keyword filters while preserving legitimate emoji ZWJ sequences (`👩‍💻`).
- **CaMeL Indirect Prompt Injection & Boundary Escalation** attempts to break out of `<untrusted>` delimiters, skip visitor consent cards, or exfiltrate `sly_data` and Bring-Your-Own-Key (BYOK) credentials via external beacons.

Open Agentic Guard catches these vectors deterministically in **sub-millisecond browser JavaScript** and binds every decision (`ALLOW`, `QUARANTINE`, or `BLOCK`) to a **SHA-256 Policy Receipt**.

---

## 3-Agent Browser Pipeline (`agent-network.json`)

```text
Untrusted Text / Peer Manifest
              │
              ▼
┌──────────────────────────────────────────────────────────┐
│ 1. context_intake (Front Agent)                          │
│    Normalizes text/JSON & enforces deny-by-default       │
│    sly_data private-context isolation (0 keys forwarded) │
└───────────────────────────┬──────────────────────────────┘
                            │
                            ▼
┌──────────────────────────────────────────────────────────┐
│ 2. camel_ipi_verifier (Deterministic Verifier Agent)     │
│    Code-point scan (BiDi, Unicode Tags + ASCII decoder,  │
│    Variation Selectors, Zero-Width) + CaMeL IPI &        │
│    MVP Profile 0.3 schema/sly_data conformance checks    │
└───────────────────────────┬──────────────────────────────┘
                            │
                            ▼
┌──────────────────────────────────────────────────────────┐
│ 3. policy_receipt (Fail-Closed Gate Agent)               │
│    Enforces ALLOW / QUARANTINE / BLOCK & signs a         │
│    Web Crypto SHA-256 Policy Receipt (oaw-guard-receipt) │
└──────────────────────────────────────────────────────────┘
```

---

## Open Agentic Web Specification Conformance Map (MVP Profile 0.3)

| Requirement | Artifact / Implementation | Status |
|---|---|---|
| **Site Manifest** | [`./agent-manifest.json`](./agent-manifest.json) (`open_agentic_guard` -> `front_man: "context_intake"`) | Conforming |
| **Portable Agent Graph** | [`./agent-network.json`](./agent-network.json) (declarative 3-agent Neuro SAN JSON profile, zero local includes) | Conforming |
| **Peer Link Map** | [`./links.json`](./links.json) (`version: 1`) | Conforming |
| **Browser Runtime** | [`./runtime.js`](./runtime.js) + [`./src/camel_ipi.js`](./src/camel_ipi.js) (ES modules, zero npm dependencies) | Conforming |
| **Cross-Origin Action Bridge** | [`./bridge/action-bridge.html`](./bridge/action-bridge.html) (`nsdeploy-actions-v1` `MessageChannel`, 3 read-only actions) | Conforming |
| **Pluggable Inference (BYOK)** | Zero-key deterministic default + optional Mozilla Otari / OpenRouter / custom OpenAI-compatible router | Conforming |
| **Trust & `sly_data` Boundary** | Deny-by-default `sly_data` redaction, visitor consent `<dialog>` before third-party fetches, fail-closed `BLOCK` | Conforming |

---

## Reusable Module Usage (Browser or Node.js 20+)

```javascript
import { scanContext, auditAgentNetwork, createPolicyReceipt } from "./src/camel_ipi.js";

const scan = scanContext(untrustedPeerOutput, { strictMode: true });
if (scan.failClosed) {
  console.error("Blocked untrusted input:", scan.verdict, scan.findings);
}
const receipt = await createPolicyReceipt(scan);
console.log("SHA-256 Receipt:", receipt.sha256);
```

---

## Local Development & Verification

Requires **Node.js 20+** (zero `npm install` needed—100% standard library + Web APIs):

```bash
# Run deterministic unit, adversarial IPI, negative-control & runtime conformance tests
node --test tests/test_ipi.mjs

# Serve locally to use the interactive browser UI
npx serve . -l 8080
# or: python -m http.server 8080
```

## Support

If this project helps your agentic workflow, please consider starring the repo on GitHub.  
More tools & notes: [xgbtxy.github.io](https://xgbtxy.github.io/) · MIT open-source (always free) — [Sponsor / Tip](https://xgbtxy.github.io/tip.html).

## License

Released under the [MIT License](./LICENSE).
