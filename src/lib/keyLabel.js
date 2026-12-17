/**
 * What a key may be called.
 *
 * A name is the only thing that tells two keys apart once they are made - the
 * prefix is random - so it is required, it is unique among the owner's active
 * keys (enforced by an index; this module only gives the friendly answer
 * first), and it is plain text: no control characters, no newlines, nothing
 * that renders differently from how it was typed.
 */

export const KEY_LABEL_MAX = 60;

/**
 * @returns {{ ok: true, label: string } | { ok: false, error: string }}
 */
export function normalizeKeyLabel(raw) {
  if (typeof raw !== 'string') return { ok: false, error: 'Give the key a name, for example "ci runner".' };
  const label = raw
    .normalize('NFC')
    // Control and format characters, including bidi overrides, which can make
    // a name read differently from what it is.
    .replace(/[\p{Cc}\p{Cf}]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!label) return { ok: false, error: 'Give the key a name, for example "ci runner".' };
  if ([...label].length > KEY_LABEL_MAX) {
    return { ok: false, error: `Keep the name to ${KEY_LABEL_MAX} characters or fewer.` };
  }
  return { ok: true, label };
}

/** Case-insensitive, as the database index compares. */
export const sameLabel = (a, b) => String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();

export default { normalizeKeyLabel, sameLabel, KEY_LABEL_MAX };
