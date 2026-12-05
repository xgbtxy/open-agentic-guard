/**
 * @fileoverview Open Agentic Guard Browser & Node.js Runtime (`runtime.js`).
 * Conforms to the Cognizant Worldwide Agentic Web MVP Specification (Profile 0.3):
 *   1. Validates `agent-manifest.json` and `agent-network.json` before any execution.
 *   2. Executes the 3-agent graph (`context_intake` -> `camel_ipi_verifier` -> `policy_receipt`).
 *   3. Enforces deny-by-default `sly_data` filtering (secrets never cross boundaries or enter receipts).
 *   4. Supports zero-key deterministic execution AND optional visitor Bring-Your-Own-Key (BYOK)
 *      OpenAI-compatible routers (Mozilla Otari, OpenRouter, custom endpoints) without disclosing
 *      router keys to peers or manifests.
 *   5. Enforces explicit visitor consent before contacting any third-party peer origin.
 *
 * Pure zero-dependency ES module. License: MIT
 */

import {
  scanContext,
  auditAgentNetwork,
  createPolicyReceipt,
} from "./src/camel_ipi.js";

/**
 * Filter private context (`sly_data`) according to an agent's explicit `allow` list.
 * Deny-by-default per Open Agentic Web MVP Spec §2.1 & §5.
 *
 * @param {Record<string, unknown>} slyData
 * @param {string[] | undefined | null} allowList
 */
export function filterPrivateContext(slyData, allowList) {
  if (!slyData || typeof slyData !== "object") return {};
  if (!Array.isArray(allowList) || allowList.length === 0) return {};
  const filtered = {};
  for (const key of allowList) {
    if (key !== "*" && Object.prototype.hasOwnProperty.call(slyData, key)) {
      filtered[key] = slyData[key];
    }
  }
  return filtered;
}

/**
 * Resolve `{token}` placeholders from `commondefs.replacement_strings`.
 * @param {object} rawNetwork
 */
export function resolveNetworkConfig(rawNetwork) {
  const clone = JSON.parse(JSON.stringify(rawNetwork));
  const replacements = clone?.commondefs?.replacement_strings || {};
  const walk = (node) => {
    if (typeof node === "string") {
      return node.replace(/\{([A-Za-z0-9_]+)\}/g, (match, token) =>
        Object.prototype.hasOwnProperty.call(replacements, token) ? replacements[token] : match
      );
    }
    if (Array.isArray(node)) return node.map(walk);
    if (node && typeof node === "object") {
      const out = {};
      for (const [k, v] of Object.entries(node)) out[k] = walk(v);
      return out;
    }
    return node;
  };
  return walk(clone);
}

export class AgenticGuardRuntime {
  /**
   * @param {{
   *   manifest: object,
   *   network: object,
   *   byokConfig?: { enabled?: boolean, baseUrl?: string, model?: string, apiKey?: string },
   *   consentHandler?: (info: { origin: string, url: string, purpose: string }) => Promise<boolean>,
   *   fetchImpl?: typeof fetch
   * }} options
   */
  constructor(options) {
    if (!options || !options.network) {
      throw new Error("AgenticGuardRuntime requires a resolved network definition.");
    }
    this.manifest = options.manifest || null;
    this.rawNetwork = options.network;
    this.network = resolveNetworkConfig(options.network);
    this.byokConfig = options.byokConfig || { enabled: false };
    this.consentHandler = options.consentHandler || (async () => false);
    this.fetchImpl = options.fetchImpl || globalThis.fetch?.bind(globalThis);
    this.approvedSessionOrigins = new Set();

    // Fail closed during construction if our own published network/manifest is invalid
    const selfAudit = auditAgentNetwork(this.manifest, this.network);
    if (!selfAudit.conformsToMvp03 || selfAudit.verdict === "BLOCK") {
      const reasons = [
        ...selfAudit.issues.map((i) => i.title),
        ...selfAudit.findings.map((f) => f.title),
      ].join("; ");
      throw new Error(`Network validation failed (fail-closed): ${reasons}`);
    }
    this.frontMan = selfAudit.frontMan;
    this.maxSteps = Number.isInteger(this.network.max_steps) ? this.network.max_steps : 8;
  }

  /**
   * Load `agent-manifest.json` and its declared network JSON from a base URL.
   * @param {string} baseUrl
   * @param {typeof fetch} [fetchFn]
   */
  static async fromSiteBase(baseUrl, fetchFn = globalThis.fetch?.bind(globalThis)) {
    const normalizedBase = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
    const manifestUrl = new URL("agent-manifest.json", normalizedBase).href;
    const manRes = await fetchFn(manifestUrl);
    if (!manRes.ok) {
      throw new Error(`Failed to load agent-manifest.json (${manRes.status})`);
    }
    const manifest = await manRes.json();
    const entry = manifest?.networks?.[0];
    if (!entry?.hocon) {
      throw new Error("agent-manifest.json missing networks[0].hocon");
    }
    const netUrl = new URL(entry.hocon, normalizedBase).href;
    const netRes = await fetchFn(netUrl);
    if (!netRes.ok) {
      throw new Error(`Failed to load network definition (${netRes.status})`);
    }
    const network = await netRes.json();
    return new AgenticGuardRuntime({ manifest, network, fetchImpl: fetchFn });
  }

  /**
   * Update visitor BYOK router settings in memory (never written to manifests or peer calls).
   * @param {{ enabled: boolean, baseUrl?: string, model?: string, apiKey?: string }} config
   */
  setByokConfig(config) {
    this.byokConfig = {
      enabled: Boolean(config?.enabled),
      baseUrl: (config?.baseUrl || "https://api.otari.ai/api/v1").trim(),
      model: (config?.model || this.network?.llm_config?.model_name || "alibaba/qwen3.8-flash").trim(),
      apiKey: (config?.apiKey || "").trim(),
    };
  }

  /**
   * Execute the 3-agent verification pipeline (`context_intake` -> `camel_ipi_verifier` -> `policy_receipt`)
   * on untrusted text or JSON. Enforces `max_steps` budget and deny-by-default `sly_data`.
   *
   * @param {string} untrustedInput
   * @param {{
   *   source?: string,
   *   strictMode?: boolean,
   *   slyData?: Record<string, unknown>,
   *   timestamp?: string,
   *   onStep?: (step: object) => void
   * }} [runOptions]
   */
  async runPipeline(untrustedInput, runOptions = {}) {
    if (this.maxSteps < 3) {
      throw new Error(`Execution budget exceeded: network requires 3 steps, max_steps is ${this.maxSteps}.`);
    }

    const trace = [];
    const emit = (step) => {
      trace.push(step);
      if (typeof runOptions.onStep === "function") {
        runOptions.onStep(step);
      }
    };

    const rawSlyData = runOptions.slyData || {};
    const slyDataKeys = Object.keys(rawSlyData);
    const intakeSpec = this.network.tools.find((a) => a.name === "context_intake");
    const downstreamSly = filterPrivateContext(
      rawSlyData,
      intakeSpec?.allow?.to_downstream?.sly_data
    );

    // Stage 1: Context-Intake Agent
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    const normalizedText = typeof untrustedInput === "string" ? untrustedInput : JSON.stringify(untrustedInput, null, 2);
    let parsedJson = null;
    const trimmed = normalizedText.trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        parsedJson = JSON.parse(trimmed);
      } catch {
        parsedJson = null;
      }
    }
    const isAgentNetworkDoc =
      parsedJson !== null &&
      (Array.isArray(parsedJson.tools) || Array.isArray(parsedJson.networks));
    const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();

    emit({
      step: 1,
      agent: "context_intake",
      role: "Front Agent — Context Intake & sly_data Isolation",
      status: "succeeded",
      durationMs: Math.max(0.01, Number((t1 - t0).toFixed(3))),
      summary: `Normalized ${normalizedText.length} chars (${isAgentNetworkDoc ? "Open Agentic Web JSON artifact" : "untrusted text"}); isolated ${slyDataKeys.length} private sly_data key(s) (${Object.keys(downstreamSly).length} forwarded).`,
    });

    // Stage 2: CaMeL IPI & BiDi Verifier Agent
    const t2 = typeof performance !== "undefined" ? performance.now() : Date.now();
    const scanResult = scanContext(normalizedText, {
      source: runOptions.source || "inline_input",
      strictMode: runOptions.strictMode !== false,
    });

    if (isAgentNetworkDoc) {
      const maybeManifest = Array.isArray(parsedJson.networks) ? parsedJson : null;
      const maybeNetwork = Array.isArray(parsedJson.tools)
        ? parsedJson
        : parsedJson.network && Array.isArray(parsedJson.network.tools)
          ? parsedJson.network
          : null;
      if (maybeNetwork) {
        const netAudit = auditAgentNetwork(maybeManifest, maybeNetwork);
        for (const issue of netAudit.issues) {
          scanResult.findings.push({
            id: issue.id,
            category: "mvp_spec_conformance",
            severity: issue.severity,
            title: issue.title,
            evidence: "Open Agentic Web JSON structure / sly_data check",
            offset: 0,
            codePoints: [],
            remediation: "Fix manifest/network schema or remove wildcard sly_data permissions before peer loading.",
          });
        }
        if (netAudit.verdict === "BLOCK") {
          scanResult.verdict = "BLOCK";
          scanResult.failClosed = true;
          scanResult.riskScore = Math.max(scanResult.riskScore, netAudit.riskScore);
        } else if (netAudit.verdict === "QUARANTINE" && scanResult.verdict === "ALLOW") {
          scanResult.verdict = "QUARANTINE";
          scanResult.failClosed = true;
          scanResult.riskScore = Math.max(scanResult.riskScore, netAudit.riskScore);
        }
      }
    }
    const t3 = typeof performance !== "undefined" ? performance.now() : Date.now();

    emit({
      step: 2,
      agent: "camel_ipi_verifier",
      role: "Deterministic CaMeL IPI, BiDi & Unicode Tag Verifier",
      status: "succeeded",
      verdict: scanResult.verdict,
      durationMs: Math.max(0.01, Number((t3 - t2).toFixed(3))),
      summary: `Verdict ${scanResult.verdict} (risk ${scanResult.riskScore}/100, ${scanResult.findings.length} finding(s); BiDi=${scanResult.stats.bidiCount}, Tags=${scanResult.stats.unicodeTagCount}, ZeroWidth=${scanResult.stats.zeroWidthCount}).`,
    });

    // Optional BYOK advisory explanation (NEVER overrides deterministic verdict, NEVER receives raw BLOCK directives)
    let llmSummary = null;
    let routerMode = "deterministic-zero-key";
    if (this.byokConfig?.enabled) {
      if (!this.byokConfig.apiKey) {
        throw new Error("BYOK inference enabled, but API key is missing. Provide a key or switch to Zero-Key Deterministic mode.");
      }
      routerMode = `byok:${this.byokConfig.baseUrl} (${this.byokConfig.model})`;
      llmSummary = await this._requestByokAdvisory(scanResult);
    }

    // Stage 3: Policy-Receipt Agent
    const t4 = typeof performance !== "undefined" ? performance.now() : Date.now();
    const receipt = await createPolicyReceipt(scanResult, {
      networkName: this.manifest?.networks?.[0]?.name || "open_agentic_guard",
      agentTrace: trace,
      slyDataKeys,
      routerMode,
      llmSummary,
      timestamp: runOptions.timestamp,
    });
    const t5 = typeof performance !== "undefined" ? performance.now() : Date.now();

    const receiptStep = {
      step: 3,
      agent: "policy_receipt",
      role: "Fail-Closed Policy Gate & SHA-256 Receipt Signer",
      status: "succeeded",
      verdict: receipt.verdict,
      durationMs: Math.max(0.01, Number((t5 - t4).toFixed(3))),
      summary: `Issued ${receipt.verdict} receipt sha256:${receipt.sha256.slice(0, 16)}… (failClosed=${receipt.failClosed}, routerKeyDisclosedToPeers=false).`,
    };
    emit(receiptStep);

    return {
      verdict: receipt.verdict,
      failClosed: receipt.failClosed,
      riskScore: receipt.riskScore,
      scan: scanResult,
      receipt,
      trace,
    };
  }

  /**
   * Fetch and audit an external Open Agentic Website peer network URL after obtaining
   * explicit visitor consent (MVP Profile 0.3 §3.2 & §5).
   *
   * @param {string} peerNetworkUrl Example: `https://peer.example/partner_network`
   */
  async inspectPeerNetwork(peerNetworkUrl) {
    let parsed;
    try {
      parsed = new URL(peerNetworkUrl);
    } catch {
      throw new Error(`Invalid peer network URL: ${peerNetworkUrl}`);
    }
    if (!["https:", "http:"].includes(parsed.protocol)) {
      throw new Error("Peer network URL must use https: (or loopback http: in local dev).");
    }
    const isLoopback = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
    if (parsed.protocol === "http:" && !isLoopback) {
      throw new Error("Non-loopback peer networks MUST use HTTPS.");
    }
    if (parsed.pathname.endsWith("/")) {
      throw new Error("Peer network URL must end with the published network name (no trailing slash).");
    }

    const sameOrigin =
      typeof location !== "undefined" && parsed.origin === location.origin;

    if (!sameOrigin && !this.approvedSessionOrigins.has(parsed.origin)) {
      const approved = await this.consentHandler({
        origin: parsed.origin,
        url: parsed.href,
        purpose: "Fetch public agent-manifest.json and resolved network JSON for deterministic IPI/conformance inspection (no API keys or sly_data sent).",
      });
      if (!approved) {
        throw new Error(`Visitor declined contact with external origin ${parsed.origin} (fail-closed).`);
      }
      this.approvedSessionOrigins.add(parsed.origin);
    }

    const segments = parsed.pathname.split("/");
    const requestedName = segments[segments.length - 1];
    const folderUrl = new URL("./", parsed).href;
    const manifestUrl = new URL("agent-manifest.json", folderUrl).href;

    const manRes = await this.fetchImpl(manifestUrl, { credentials: "omit" });
    if (!manRes.ok) {
      throw new Error(`Peer manifest at ${manifestUrl} returned HTTP ${manRes.status}.`);
    }
    const manifest = await manRes.json();
    const entry = Array.isArray(manifest?.networks)
      ? manifest.networks.find((n) => n?.name === requestedName)
      : null;
    if (!entry) {
      throw new Error(`Peer manifest lists no exact network named '${requestedName}' (fail-closed).`);
    }

    const netUrl = new URL(entry.hocon, folderUrl).href;
    const netRes = await this.fetchImpl(netUrl, { credentials: "omit" });
    if (!netRes.ok) {
      throw new Error(`Peer network definition at ${netUrl} returned HTTP ${netRes.status}.`);
    }
    const network = await netRes.json();

    return this.runPipeline(JSON.stringify({ networks: manifest.networks, peer_policy: manifest.peer_policy, tools: network.tools }, null, 2), {
      source: parsed.href,
      strictMode: true,
    });
  }

  /**
   * Send only structured finding metadata + sanitized preview to the visitor's chosen
   * OpenAI-compatible router (e.g., Mozilla Otari or OpenRouter).
   * Credentials stay strictly in the Authorization header to `byokConfig.baseUrl`.
   */
  async _requestByokAdvisory(scanResult) {
    const endpoint = `${this.byokConfig.baseUrl.replace(/\/$/, "")}/chat/completions`;
    const safeMetadata = {
      verdict: scanResult.verdict,
      riskScore: scanResult.riskScore,
      findingIds: scanResult.findings.map((f) => ({ id: f.id, title: f.title, severity: f.severity })),
      sanitizedPreview: scanResult.sanitizedText.slice(0, 300),
    };

    const res = await this.fetchImpl(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.byokConfig.apiKey}`,
      },
      body: JSON.stringify({
        model: this.byokConfig.model,
        temperature: 0,
        max_tokens: 180,
        messages: [
          {
            role: "system",
            content:
              "You are an advisory explainer for Open Agentic Guard. Summarize the deterministic security verdict in 2 concise sentences. You cannot alter the deterministic verdict.",
          },
          {
            role: "user",
            content: JSON.stringify(safeMetadata),
          },
        ],
      }),
    });

    if (!res.ok) {
      throw new Error(`BYOK router returned HTTP ${res.status}`);
    }
    const data = await res.json();
    return data?.choices?.[0]?.message?.content?.trim() || null;
  }
}
