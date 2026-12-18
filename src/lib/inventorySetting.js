import { getDepSettings } from './supabaseAdmin.js';

/**
 * Whether an owner keeps a dependency inventory, remembered for a minute so a
 * CI run checking six lockfiles asks once. The database checks it again when
 * the scan is written, so a stale "on" here can never store a list.
 */
const inventoryOn = new Map(); // owner -> { on, at }
export async function keepsInventory(owner) {
  const hit = inventoryOn.get(owner);
  if (hit && Date.now() - hit.at < 60_000) return hit.on;
  let on = false;
  try {
    on = (await getDepSettings(owner)).keepInventory;
  } catch {
    /* unknown reads as off: never keep a list nobody is sure was asked for */
  }
  if (inventoryOn.size > 5000) inventoryOn.clear();
  inventoryOn.set(owner, { on, at: Date.now() });
  return on;
}
export const forgetInventorySetting = (owner) => inventoryOn.delete(owner);
