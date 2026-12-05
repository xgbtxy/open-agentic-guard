/**
 * @fileoverview Shared read-only verification actions exposed to peer Open Agentic Websites
 * via ./bridge/action-bridge.html (`callerOrigins: ["*"]`).
 * License: MIT
 */

import { buildGuardActions } from "../site-actions.js";

export function registerActions(actions) {
  for (const def of buildGuardActions(["*"])) {
    actions.register(def);
  }
}
