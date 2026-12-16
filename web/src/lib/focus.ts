// Tab stays inside the open surface. Recompute the endpoints on each Tab
// because editors can add, hide or disable controls while they're open.
export function focusScope(node: HTMLElement) {
  const prior = document.activeElement;
  const controls = () => Array.from(node.querySelectorAll<HTMLElement>(
    'button, a[href], input, select, textarea, [tabindex]'
  )).filter(el => el.tabIndex >= 0 && !el.matches(':disabled') && el.getClientRects().length);
  function handleTab(e: KeyboardEvent) {
    if (e.key !== 'Tab') return;
    const items = controls();
    const i = items.findIndex(el => el === document.activeElement);
    if (i < 0 || (e.shiftKey ? i === 0 : i === items.length - 1)) {
      e.preventDefault();
      (items[e.shiftKey ? items.length - 1 : 0] ?? node).focus();
    }
  }
  (controls()[0] ?? node).focus({ preventScroll: true });
  node.addEventListener('keydown', handleTab);
  return {
    destroy() {
      node.removeEventListener('keydown', handleTab);
      if (prior instanceof HTMLElement && prior.isConnected) prior.focus({ preventScroll: true });
    }
  };
}
