// Pure UI decisions, kept apart from app.js so that they can be tested without a DOM.

/**
 * What the CLOAKED status line must say. Anything that leaves the device unmasked, or a failed
 * round-trip check, is a warning and never the green "safe" message.
 * @returns {{ warn: boolean, messages: { key: string, params: object }[] }}
 */
export function describeCloakStatus(result) {
  const { totalCount, enabledCount, elapsedMs } = result.stats;
  const off = totalCount - enabledCount;
  const warnings = [];
  if (off > 0) warnings.push({ key: 'cloaked.statusPartial', params: { count: enabledCount, off } });
  // Only an explicit false counts: a core that does not report the check yet is not a failure.
  if (result.roundTripOk === false) warnings.push({ key: 'cloaked.statusRoundTrip', params: {} });
  if (warnings.length) return { warn: true, messages: warnings };

  const ms = elapsedMs.toFixed(1);
  const message = enabledCount > 0
    ? { key: 'cloaked.status', params: { count: enabledCount, ms } }
    : { key: 'cloaked.statusNone', params: { ms } };
  return { warn: false, messages: [message] };
}

/**
 * What an Escape key press means for the double-Esc burn.
 * 'ignore': closes a dialog, cancels an IME conversion or auto-repeats.
 * 'field': pressed while typing, so it must never destroy the draft.
 * 'count': one of the two presses that burn the session.
 */
export function escapeAction(event, dialogOpen = false) {
  if (event.repeat || event.isComposing || event.keyCode === 229 || dialogOpen) return 'ignore';
  const tag = String(event.target?.tagName ?? '').toUpperCase();
  return tag === 'TEXTAREA' || tag === 'INPUT' ? 'field' : 'count';
}
