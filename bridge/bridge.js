/**
 * @fileoverview Minimal clean-room MIT implementation of the Open Agentic Web
 * `nsdeploy-actions-v1` MessageChannel read-only action bridge responder.
 * Allows peer Open Agentic Websites to invoke read-only deterministic IPI verification
 * in an isolated iframe without exposing caller credentials.
 * License: MIT
 */

const PROTOCOL = "nsdeploy-actions-v1";

async function startBridge() {
  const manifestRes = await fetch(new URL("./agent-manifest.json", location.href));
  if (!manifestRes.ok) {
    throw new Error(`Bridge manifest HTTP ${manifestRes.status}`);
  }
  const manifest = await manifestRes.json();
  const entries = [];
  if (manifest.actions?.version === 1 && typeof manifest.actions.module === "string") {
    const mod = await import(new URL(manifest.actions.module, location.href).href);
    if (typeof mod.registerActions === "function") {
      await mod.registerActions({
        register: (def) => entries.push(def),
      });
    }
  }

  const peer = window.opener || (window.parent !== window ? window.parent : null);
  if (!peer) {
    document.body.textContent = "Open Agentic Guard Action Bridge (ready for peer iframe connection).";
    return;
  }

  let connected = false;
  const announceReady = () => {
    if (!connected) {
      peer.postMessage({ protocol: PROTOCOL, type: "ready" }, "*");
    }
  };
  const timer = setInterval(announceReady, 250);
  announceReady();
  window.addEventListener("pagehide", () => clearInterval(timer), { once: true });

  window.addEventListener("message", (event) => {
    if (
      connected ||
      event.source !== peer ||
      event.origin === "null" ||
      event.data?.protocol !== PROTOCOL ||
      event.data?.type !== "connect" ||
      event.ports.length !== 1
    ) {
      return;
    }
    connected = true;
    clearInterval(timer);

    const callerOrigin = event.origin;
    const allowed = entries.filter(
      (e) =>
        e.effect === "read" &&
        Array.isArray(e.callerOrigins) &&
        (e.callerOrigins.includes("*") || e.callerOrigins.includes(callerOrigin))
    );

    const port = event.ports[0];
    const seenIds = new Set();

    port.onmessage = async ({ data }) => {
      const id = data?.id;
      if (!Number.isSafeInteger(id)) return;
      try {
        if (data.type === "catalog") {
          const value = allowed.map(({ name, description, inputSchema, outputSchema, effect }) => ({
            name,
            description,
            inputSchema,
            outputSchema,
            effect,
          }));
          port.postMessage({ id, ok: true, value });
          return;
        }
        if (data.type !== "execute") {
          throw new Error("Unsupported bridge request type.");
        }
        if (typeof data.requestId !== "string" || !data.requestId || seenIds.has(data.requestId)) {
          throw new Error("Invalid or duplicate requestId.");
        }
        const action = allowed.find((e) => e.name === data.name);
        if (!action) {
          throw new Error(`Action '${data.name}' is not exposed to ${callerOrigin}.`);
        }
        seenIds.add(data.requestId);
        const value = await action.execute(data.args || {}, {
          requestId: data.requestId,
          callerOrigin,
        });
        port.postMessage({ id, ok: true, value });
      } catch (err) {
        port.postMessage({ id, ok: false, error: String(err?.message || err) });
      }
    };
    port.start();
  });
}

startBridge().catch((err) => {
  document.body.textContent = `Bridge initialization error: ${err.message}`;
});
