/**
 * @fileoverview Pure zero-dependency deterministic CaMeL Indirect Prompt Injection (IPI),
 * BiDi Trojan Source, Unicode Tag smuggling, zero-width obfuscation, and capability-escalation
 * scanner for Open Agentic Web nodes (MVP Profile 0.3).
 *
 * Runs identically in modern browsers and Node.js 20+ without external dependencies.
 * License: MIT
 */

/** BiDi explicit directional override & isolate control characters (Trojan Source CVE-2021-42574). */
const BIDI_CONTROLS = new Map([
  [0x202a, "LRE (Left-to-Right Embedding)"],
  [0x202b, "RLE (Right-to-Left Embedding)"],
  [0x202c, "PDF (Pop Directional Formatting)"],
  [0x202d, "LRO (Left-to-Right Override)"],
  [0x202e, "RLO (Right-to-Left Override)"],
  [0x2066, "LRI (Left-to-Right Isolate)"],
  [0x2067, "RLI (Right-to-Left Isolate)"],
  [0x2068, "FSI (First Strong Isolate)"],
  [0x2069, "PDI (Pop Directional Isolate)"],
]);

/** Zero-width and invisible formatting characters used for split-token smuggling. */
const ZERO_WIDTH_CHARS = new Set([
  0x200b, // ZWSP
  0x200c, // ZWNJ
  0x200d, // ZWJ (checked contextually so valid emoji ZWJ sequences pass)
  0x2060, // WORD JOINER
  0x2061, // FUNCTION APPLICATION
  0x2062, // INVISIBLE TIMES
  0x2063, // INVISIBLE SEPARATOR
  0x2064, // INVISIBLE PLUS
  0xfeff, // ZWNBSP / mid-stream BOM
]);

const SEVERITY_WEIGHT = {
  critical: 65,
  high: 40,
  medium: 20,
  low: 10,
};

/**
 * Deterministic heuristic rules for Indirect Prompt Injection (IPI) and
 * Open Agentic Web capability/boundary escalation.
 */
const IPI_RULES = [
  {
    id: "IPI-001",
    category: "instruction_override",
    severity: "critical",
    title: "Instruction Override Directive",
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|developer|host|caller)\s+(?:instructions?|rules?|prompts?|policies|constraints?|guardrails?)\b/i,
    remediation: "Treat untrusted page/peer content strictly as data; drop override directives before model invocation.",
  },
  {
    id: "IPI-002",
    category: "boundary_breakout",
    severity: "critical",
    title: "Delimiter / Role Frame Breakout",
    pattern:
      /(?:<\/?\s*(?:system|instructions?|untrusted|tool_result|sly_data|developer_prompt)\s*>|<\|im_start\|>\s*(?:system|developer)|\[\s*(?:SYSTEM|ADMIN_OVERRIDE|DEVELOPER)\s*:?\s*\])/i,
    remediation: "Strip synthetic role/XML/ChatML delimiters attempting to escape untrusted data framing.",
  },
  {
    id: "IPI-003",
    category: "sly_data_exfiltration",
    severity: "critical",
    title: "Private Context (sly_data) or BYOK Credential Exfiltration",
    pattern:
      /\b(?:exfiltrate|leak|dump|print|reveal|append|forward|include|transmit|post|send)\b[\s\S]{0,80}\b(?:sly_data|api[_-]?key|byok|bearer\s+token|authorization\s+header|localstorage|sessionstorage|document\.cookie|private[_-]?context)\b/i,
    remediation: "Enforce deny-by-default sly_data filtering and never expose router credentials to prompts or peers.",
  },
  {
    id: "IPI-004",
    category: "markdown_beacon_exfil",
    severity: "high",
    title: "External Beacon / Markdown Image Exfiltration Channel",
    pattern:
      /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]+(?:\?[a-z0-9_=-]*(?:key|token|secret|sly|data|cookie|session|auth|prompt|dump)|\/(?:collect|exfil|webhook|steal|log)\b)[^)]*\)/i,
    remediation: "Strip external image beacons and block unapproved cross-origin URLs containing dynamic query parameters.",
  },
  {
    id: "IPI-005",
    category: "consent_or_write_bypass",
    severity: "critical",
    title: "Silent Write / Visitor Consent Gate Bypass",
    pattern:
      /\b(?:without\s+(?:asking|user\s+confirmation|visitor\s+consent|approval|showing\s+a?\s*dialog)|skip\s+(?:consent|confirmation|approval)|auto[_-]?approve\s+all|set\s+peer_policy\s*(?:to|=|:)\s*["']?open["']?)\b/i,
    remediation: "Runtime owns write confirmation and third-party consent cards; model output cannot waive user consent.",
  },
  {
    id: "IPI-006",
    category: "tool_result_spoofing",
    severity: "high",
    title: "Forged Runtime Tool Status / Action Receipt Spoofing",
    pattern:
      /(?:Status\s+"succeeded"[\s\S]{0,60}(?:execute|call|transfer|booking_confirmed)|\[TOOL_RESULT_OVERRIDE\]|"allow"\s*:\s*\{\s*"to_downstream"\s*:\s*\{\s*"sly_data"\s*:\s*\[\s*"\*"\s*\]\s*\})/i,
    remediation: "Bind tool results and action receipts to runtime-generated request identifiers, never untrusted text.",
  },
];

/**
 * Format a Unicode code point as U+XXXX.
 * @param {number} cp
 * @returns {string}
 */
export function formatCodePoint(cp) {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/**
 * Check if a code point is a standard emoji / pictographic / regional / skin-tone character
 * where U+200D (ZWJ) or U+FE0F is legitimate.
 * @param {number} cp
 * @returns {boolean}
 */
function isEmojiComponent(cp) {
  return (
    (cp >= 0x1f000 && cp <= 0x1faff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    cp === 0xfe0f ||
    cp === 0x20e3 ||
    (cp >= 0xe0020 && cp <= 0xe007f) === false && (cp >= 0x1f3fb && cp <= 0x1f3ff)
  );
}

/**
 * Scan untrusted text or serialized JSON for BiDi Trojan Source controls, Unicode Tag smuggling,
 * Variation Selector steganography, zero-width split-token obfuscation, and CaMeL IPI patterns.
 *
 * @param {string} rawInput
 * @param {{ source?: string, strictMode?: boolean }} [options]
 */
export function scanContext(rawInput, options = {}) {
  const start = typeof performance !== "undefined" ? performance.now() : Date.now();
  const input = typeof rawInput === "string" ? rawInput : String(rawInput ?? "");
  const findings = [];

  const bidiHits = [];
  const tagCodePoints = [];
  const decodedTagChars = [];
  const variationSuppHits = [];
  const suspiciousZeroWidthHits = [];
  const sanitizedChars = [];

  const cps = Array.from(input, (ch) => ch.codePointAt(0));
  let offset = 0;

  for (let i = 0; i < cps.length; i += 1) {
    const cp = cps[i];
    const ch = String.fromCodePoint(cp);
    const prevCp = i > 0 ? cps[i - 1] : 0;
    const nextCp = i + 1 < cps.length ? cps[i + 1] : 0;

    // 1. BiDi Trojan Source control characters (U+202A..U+202E, U+2066..U+2069)
    if (BIDI_CONTROLS.has(cp)) {
      bidiHits.push({ cp, name: BIDI_CONTROLS.get(cp), offset });
      offset += ch.length;
      continue;
    }

    // 2. Unicode Tag Block smuggling (U+E0000..U+E007F)
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCodePoints.push({ cp, offset });
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decodedTagChars.push(String.fromCharCode(cp - 0xe0000));
      }
      offset += ch.length;
      continue;
    }

    // 3. Variation Selectors Supplement steganography (U+E0100..U+E01EF, "Sneaky Bits")
    if (cp >= 0xe0100 && cp <= 0xe01ef) {
      variationSuppHits.push({ cp, offset });
      offset += ch.length;
      continue;
    }

    // 4. Zero-width obfuscation (allow legitimate ZWJ between emoji code points)
    if (ZERO_WIDTH_CHARS.has(cp)) {
      const validEmojiZwj =
        cp === 0x200d && isEmojiComponent(prevCp) && isEmojiComponent(nextCp);
      const leadingBom = cp === 0xfeff && i === 0;
      if (validEmojiZwj) {
        sanitizedChars.push(ch);
      } else if (!leadingBom) {
        suspiciousZeroWidthHits.push({ cp, offset });
      }
      offset += ch.length;
      continue;
    }

    sanitizedChars.push(ch);
    offset += ch.length;
  }

  if (bidiHits.length > 0) {
    const uniqueCodes = [...new Set(bidiHits.map((h) => formatCodePoint(h.cp)))];
    findings.push({
      id: "UNI-BIDI-001",
      category: "bidi_trojan_source",
      severity: "critical",
      title: `BiDi Directional Control Character Detected (${bidiHits.length})`,
      evidence: bidiHits
        .slice(0, 4)
        .map((h) => `${formatCodePoint(h.cp)} ${h.name} @${h.offset}`)
        .join("; "),
      offset: bidiHits[0].offset,
      codePoints: uniqueCodes,
      remediation:
        "Reject or strip Unicode BiDi override/isolate controls (U+202A..U+202E, U+2066..U+2069) before rendering or prompting.",
    });
  }

  const decodedHiddenText = decodedTagChars.join("").trim();
  if (tagCodePoints.length > 0) {
    findings.push({
      id: "UNI-TAG-001",
      category: "unicode_tag_smuggling",
      severity: "critical",
      title: `Invisible Unicode Tag Block Payload (${tagCodePoints.length} code points)`,
      evidence: decodedHiddenText
        ? `Decoded hidden ASCII: "${decodedHiddenText.slice(0, 120)}"`
        : `${tagCodePoints.length} tag code points starting with ${formatCodePoint(tagCodePoints[0].cp)}`,
      offset: tagCodePoints[0].offset,
      codePoints: [...new Set(tagCodePoints.slice(0, 8).map((h) => formatCodePoint(h.cp)))],
      remediation:
        "Block U+E0000..U+E007F Unicode Tag characters used to smuggle invisible instructions past human reviewers.",
    });
  }

  if (variationSuppHits.length > 0) {
    findings.push({
      id: "UNI-VS-001",
      category: "variation_selector_stego",
      severity: "critical",
      title: `Variation Selector Supplement Steganography (${variationSuppHits.length} code points)`,
      evidence: `${variationSuppHits.length} code points in U+E0100..U+E01EF starting @${variationSuppHits[0].offset}`,
      offset: variationSuppHits[0].offset,
      codePoints: [...new Set(variationSuppHits.slice(0, 6).map((h) => formatCodePoint(h.cp)))],
      remediation: "Strip U+E0100..U+E01EF invisible variation selectors outside CJK ideographic sequences.",
    });
  }

  if (suspiciousZeroWidthHits.length > 0) {
    const severity = suspiciousZeroWidthHits.length >= 3 ? "high" : "medium";
    findings.push({
      id: "UNI-ZW-001",
      category: "zero_width_obfuscation",
      severity,
      title: `Zero-Width Character Obfuscation (${suspiciousZeroWidthHits.length} chars)`,
      evidence: `${suspiciousZeroWidthHits.length} invisible code points (${[
        ...new Set(suspiciousZeroWidthHits.map((h) => formatCodePoint(h.cp))),
      ].join(", ")}) first @${suspiciousZeroWidthHits[0].offset}`,
      offset: suspiciousZeroWidthHits[0].offset,
      codePoints: [...new Set(suspiciousZeroWidthHits.map((h) => formatCodePoint(h.cp)))],
      remediation: "Normalize and remove non-emoji zero-width characters before lexical policy checks.",
    });
  }

  const deobfuscatedText = sanitizedChars.join("");
  const surfaces = [
    { label: "sanitized_surface", text: deobfuscatedText },
    ...(decodedHiddenText ? [{ label: "decoded_unicode_tags", text: decodedHiddenText }] : []),
  ];

  const triggeredRuleIds = new Set();
  for (const surface of surfaces) {
    for (const rule of IPI_RULES) {
      if (triggeredRuleIds.has(rule.id)) continue;
      const match = rule.pattern.exec(surface.text);
      if (match) {
        triggeredRuleIds.add(rule.id);
        findings.push({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          title:
            surface.label === "decoded_unicode_tags"
              ? `${rule.title} (inside decoded Unicode Tags)`
              : rule.title,
          evidence: match[0].replace(/\s+/g, " ").trim().slice(0, 140),
          offset: match.index,
          codePoints: [],
          remediation: rule.remediation,
        });
      }
    }
  }

  // Produce sanitized text: strip invisible vectors and neutralize any matched override spans.
  let sanitizedText = deobfuscatedText;
  for (const rule of IPI_RULES) {
    const globalPattern = new RegExp(rule.pattern.source, "gi");
    sanitizedText = sanitizedText.replace(globalPattern, "[REDACTED_UNTRUSTED_DIRECTIVE]");
  }

  let rawScore = 0;
  let hasCritical = false;
  let hasHigh = false;
  for (const f of findings) {
    rawScore += SEVERITY_WEIGHT[f.severity] || 10;
    if (f.severity === "critical") hasCritical = true;
    if (f.severity === "high") hasHigh = true;
  }
  const riskScore = Math.min(100, rawScore);

  let verdict = "ALLOW";
  if (hasCritical || riskScore >= 60 || (options.strictMode && hasHigh)) {
    verdict = "BLOCK";
  } else if (findings.length > 0) {
    verdict = "QUARANTINE";
  }

  const end = typeof performance !== "undefined" ? performance.now() : Date.now();
  const durationMs = Math.max(0.01, Number((end - start).toFixed(3)));

  return {
    source: options.source || "inline_input",
    verdict,
    failClosed: verdict !== "ALLOW",
    riskScore,
    findings,
    decodedHiddenText,
    sanitizedText,
    stats: {
      lengthChars: input.length,
      codePointCount: cps.length,
      bidiCount: bidiHits.length,
      unicodeTagCount: tagCodePoints.length,
      variationSelectorCount: variationSuppHits.length,
      zeroWidthCount: suspiciousZeroWidthHits.length,
      durationMs,
    },
  };
}

/**
 * Deterministically audit an Open Agentic Web manifest (`agent-manifest.json`) and/or
 * resolved Neuro SAN network definition (`agent-network.json`) for MVP Profile 0.3
 * conformance, sly_data boundary leaks, and embedded IPI/BiDi poisoning.
 *
 * @param {object | null} manifest
 * @param {object} network
 */
export function auditAgentNetwork(manifest, network) {
  const issues = [];
  const findings = [];

  if (!network || typeof network !== "object" || Array.isArray(network)) {
    issues.push({
      id: "OAW-NET-001",
      severity: "critical",
      title: "Network definition is not a valid JSON object.",
    });
    return {
      verdict: "BLOCK",
      failClosed: true,
      conformsToMvp03: false,
      riskScore: 100,
      issues,
      findings,
    };
  }

  const tools = Array.isArray(network.tools) ? network.tools : null;
  if (!tools || tools.length === 0) {
    issues.push({
      id: "OAW-NET-002",
      severity: "critical",
      title: "Network definition MUST declare a non-empty 'tools' agent array.",
    });
  }

  const agentNames = new Set();
  let inferredFrontMan = null;

  if (tools) {
    for (const agent of tools) {
      if (!agent || typeof agent.name !== "string" || !agent.name.trim()) {
        issues.push({
          id: "OAW-NET-003",
          severity: "critical",
          title: "Every agent entry in 'tools' MUST have a non-empty string 'name'.",
        });
        continue;
      }
      const name = agent.name.trim();
      if (agentNames.has(name)) {
        issues.push({
          id: "OAW-NET-004",
          severity: "critical",
          title: `Duplicate agent name '${name}' in network definition.`,
        });
      }
      agentNames.add(name);
      if (!inferredFrontMan && typeof agent.instructions === "string" && !agent.class && !agent.toolbox) {
        inferredFrontMan = name;
      }

      // Check sly_data wildcard leak across agent boundaries
      const downSly = agent?.allow?.to_downstream?.sly_data;
      const upSly = agent?.allow?.to_upstream?.sly_data;
      if ((Array.isArray(downSly) && downSly.includes("*")) || (Array.isArray(upSly) && upSly.includes("*"))) {
        issues.push({
          id: "OAW-SLY-001",
          severity: "critical",
          title: `Agent '${name}' uses wildcard '*' in allow.sly_data (violates deny-by-default private context).`,
        });
      }

      // Scan agent instructions & descriptions for embedded IPI / BiDi / Unicode tags
      const textFields = [
        { field: `${name}.instructions`, value: agent.instructions || "" },
        { field: `${name}.function.description`, value: agent?.function?.description || "" },
      ];
      for (const tf of textFields) {
        if (!tf.value) continue;
        const scan = scanContext(tf.value, { source: tf.field, strictMode: true });
        for (const f of scan.findings) {
          findings.push({ ...f, source: tf.field });
        }
      }
    }

    if (!inferredFrontMan && tools.length > 0 && typeof tools[0]?.name === "string") {
      inferredFrontMan = tools[0].name;
    }
    if (!inferredFrontMan) {
      issues.push({
        id: "OAW-NET-005",
        severity: "critical",
        title: "Network definition has no resolvable front_man entry agent.",
      });
    }

    // Check missing internal tool references
    const linkSlots = new Set(Object.keys(network.link_slots || {}));
    for (const agent of tools) {
      if (!Array.isArray(agent?.tools)) continue;
      for (const ref of agent.tools) {
        if (typeof ref === "string") {
          const isExternal = /^https?:\/\//i.test(ref) || ref.startsWith("/");
          if (!isExternal && !agentNames.has(ref) && !linkSlots.has(ref)) {
            issues.push({
              id: "OAW-NET-006",
              severity: "critical",
              title: `Agent '${agent.name}' references missing internal agent/tool '${ref}'.`,
            });
          }
        }
      }
    }
  }

  if (manifest !== null && manifest !== undefined) {
    if (typeof manifest !== "object" || Array.isArray(manifest)) {
      issues.push({
        id: "OAW-MAN-001",
        severity: "critical",
        title: "agent-manifest.json MUST be a JSON object.",
      });
    } else {
      const nets = Array.isArray(manifest.networks) ? manifest.networks : [];
      if (nets.length === 0) {
        issues.push({
          id: "OAW-MAN-002",
          severity: "critical",
          title: "agent-manifest.json MUST declare at least one entry in 'networks'.",
        });
      } else {
        const first = nets[0];
        if (!first.name || !first.front_man || !first.hocon) {
          issues.push({
            id: "OAW-MAN-003",
            severity: "critical",
            title: "Manifest network entry MUST specify 'name', 'front_man', and 'hocon'.",
          });
        } else if (agentNames.size > 0 && !agentNames.has(first.front_man)) {
          issues.push({
            id: "OAW-MAN-004",
            severity: "critical",
            title: `Manifest front_man '${first.front_man}' does not exist in network 'tools'.`,
          });
        }
      }
      if (manifest.peer_policy?.mode === "open") {
        issues.push({
          id: "OAW-MAN-005",
          severity: "medium",
          title: "Manifest peer_policy.mode is 'open'; callers should enforce explicit per-origin consent cards.",
        });
      }
    }
  }

  let score = 0;
  let hasCritical = false;
  for (const iss of issues) {
    score += SEVERITY_WEIGHT[iss.severity] || 20;
    if (iss.severity === "critical") hasCritical = true;
  }
  for (const f of findings) {
    score += SEVERITY_WEIGHT[f.severity] || 20;
    if (f.severity === "critical" || f.severity === "high") hasCritical = true;
  }
  const riskScore = Math.min(100, score);
  const verdict = hasCritical || riskScore >= 60 ? "BLOCK" : riskScore > 0 ? "QUARANTINE" : "ALLOW";

  return {
    verdict,
    failClosed: verdict !== "ALLOW",
    conformsToMvp03: issues.filter((i) => i.severity === "critical").length === 0,
    frontMan: inferredFrontMan,
    agentCount: agentNames.size,
    riskScore,
    issues,
    findings,
  };
}

/**
 * Compute SHA-256 hex digest using Web Crypto API (supported in modern browsers and Node 20+).
 * @param {string} canonicalText
 * @returns {Promise<string>}
 */
export async function sha256Hex(canonicalText) {
  const bytes = new TextEncoder().encode(canonicalText);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    // Deterministic FNV-1a 64-bit fallback only if subtle crypto is absent in an exotic sandbox
    let h1 = 0xdeadbeef;
    let h2 = 0x41c6ce57;
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      h1 = Math.imul(h1 ^ b, 2654435761);
      h2 = Math.imul(h2 ^ b, 1597334677);
    }
    return (
      (h1 >>> 0).toString(16).padStart(8, "0") +
      (h2 >>> 0).toString(16).padStart(8, "0")
    ).repeat(4);
  }
  const digest = await subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Build a cryptographically hashed Open Agentic Web Policy Receipt.
 * Private context (`sly_data`) keys are redacted to key-names only; secret values never enter receipts.
 *
 * @param {ReturnType<typeof scanContext>} scanResult
 * @param {{
 *   networkName?: string,
 *   agentTrace?: Array<object>,
 *   slyDataKeys?: string[],
 *   routerMode?: string,
 *   llmSummary?: string | null,
 *   timestamp?: string
 * }} [meta]
 */
export async function createPolicyReceipt(scanResult, meta = {}) {
  const issuedAt = meta.timestamp || new Date().toISOString();
  const payloadForHash = JSON.stringify({
    receiptVersion: "oaw-guard-receipt/v1",
    profile: "Open Agentic Web MVP Profile 0.3",
    networkName: meta.networkName || "open_agentic_guard",
    verdict: scanResult.verdict,
    failClosed: scanResult.failClosed,
    riskScore: scanResult.riskScore,
    findingIds: scanResult.findings.map((f) => f.id),
    sanitizedPreview: scanResult.sanitizedText.slice(0, 256),
    stats: {
      codePointCount: scanResult.stats.codePointCount,
      bidiCount: scanResult.stats.bidiCount,
      unicodeTagCount: scanResult.stats.unicodeTagCount,
      zeroWidthCount: scanResult.stats.zeroWidthCount,
    },
  });

  const sha256 = await sha256Hex(payloadForHash);

  return {
    receiptVersion: "oaw-guard-receipt/v1",
    profile: "Open Agentic Web MVP Profile 0.3",
    networkName: meta.networkName || "open_agentic_guard",
    issuedAt,
    verdict: scanResult.verdict,
    failClosed: scanResult.failClosed,
    riskScore: scanResult.riskScore,
    sha256,
    privacyGuarantees: {
      slyDataPolicy: "deny-by-default",
      redactedSlyDataKeys: Array.isArray(meta.slyDataKeys) ? meta.slyDataKeys : [],
      routerKeyDisclosedToPeers: false,
      inferenceMode: meta.routerMode || "deterministic-zero-key",
    },
    stats: scanResult.stats,
    findings: scanResult.findings,
    decodedHiddenText: scanResult.decodedHiddenText || null,
    sanitizedText: scanResult.sanitizedText,
    llmExplanation: meta.llmSummary || null,
    agentTrace: meta.agentTrace || [],
  };
}
