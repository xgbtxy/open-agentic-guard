/**
 * @fileoverview Registers Open Agentic Guard's read-only verification actions with any
 * conforming Open Agentic Web browser runtime (`actions.module`).
 * License: MIT
 */

import { scanContext, auditAgentNetwork, createPolicyReceipt } from "./src/camel_ipi.js";

export function buildGuardActions(callerOrigins = ["*"]) {
  return [
    {
      name: "scan_untrusted_context",
      description:
        "Deterministically scan untrusted text or tool output for BiDi Trojan Source controls (U+202A..U+202E, U+2066..U+2069), Unicode Tag smuggling (U+E0000..U+E007F), zero-width split tokens, and CaMeL Indirect Prompt Injection.",
      effect: "read",
      callerOrigins,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: {
            type: "string",
            description: "Untrusted text or serialized JSON payload to inspect.",
          },
          source: {
            type: "string",
            description: "Optional label identifying the untrusted input source.",
          },
          strictMode: {
            type: "boolean",
            description: "Fail closed (BLOCK) on high-severity findings in addition to critical findings.",
          },
        },
      },
      execute: async (args) => {
        const scan = scanContext(args.text, {
          source: args.source || "site_action",
          strictMode: args.strictMode !== false,
        });
        return createPolicyReceipt(scan, {
          networkName: "open_agentic_guard",
          routerMode: "site-action-read",
        });
      },
    },
    {
      name: "audit_agent_network",
      description:
        "Audit an Open Agentic Web manifest and/or resolved Neuro SAN JSON network definition for MVP Profile 0.3 conformance, sly_data wildcard leaks, and embedded IPI/BiDi instructions.",
      effect: "read",
      callerOrigins,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["network"],
        properties: {
          manifest: {
            type: "object",
            description: "Optional parsed agent-manifest.json object.",
          },
          network: {
            type: "object",
            description: "Parsed resolved agent-network.json object.",
          },
        },
      },
      execute: async (args) => auditAgentNetwork(args.manifest || null, args.network),
    },
    {
      name: "get_guard_capabilities",
      description:
        "Return Open Agentic Guard version, MVP Profile 0.3 conformance metadata, and deterministic rule categories.",
      effect: "read",
      callerOrigins,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: async () => ({
        brand: "Open Agentic Guard",
        network: "open_agentic_guard",
        profile: "worldwide-agentic-web-mvp/0.3",
        license: "MIT",
        agents: ["context_intake", "camel_ipi_verifier", "policy_receipt"],
        deterministicChecks: [
          "UNI-BIDI-001 (U+202A..U+202E, U+2066..U+2069)",
          "UNI-TAG-001 (U+E0000..U+E007F hidden ASCII tag decoding)",
          "UNI-VS-001 (U+E0100..U+E01EF variation selector steganography)",
          "UNI-ZW-001 (zero-width split-token obfuscation)",
          "IPI-001..IPI-006 (override directives, boundary breakouts, sly_data/BYOK exfil, consent bypass)",
          "OAW-MAN/NET/SLY (MVP Profile 0.3 manifest & network validation)",
        ],
      }),
    },
  ];
}

export function registerActions(actions) {
  for (const def of buildGuardActions(["*"])) {
    actions.register(def);
  }
}
