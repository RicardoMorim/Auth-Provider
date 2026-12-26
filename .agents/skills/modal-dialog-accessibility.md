# Modal/Dialog Accessibility

## Required Patterns (WCAG 2.2 AA)

### 1. Use Native `<dialog>` or Accessible Library

```tsx
// ✅ Radix Dialog (handles all accessibility)
import * as Dialog from '@radix-ui/react-dialog';

<Dialog.Root>
  <Dialog.Trigger>Open</Dialog.Trigger>
  <Dialog.Portal>
    <Dialog.Overlay className="overlay" />
    <Dialog.Content className="content">
      <Dialog.Title>Dialog Title</Dialog.Title>
      <Dialog.Description>Dialog description</Dialog.Description>
      <Dialog.Close>Close</Dialog.Close>
      {/* content */}
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

// ✅ Native dialog (with polyfill for Safari)
<dialog id="my-dialog">
  <form method="dialog">
    <h2>Dialog Title</h2>
    <p>Dialog description</p>
    <button value="cancel">Cancel</button>
    <button id="confirm" value="confirm">Confirm</button>
  </form>
</dialog>
```

### 2. Focus Management (MANDATORY)

```tsx
// ✅ Focus trap - focus stays in dialog
// ✅ Initial focus - first focusable element
// ✅ Focus restoration - return to trigger on close

// Radix Dialog handles this automatically
// For native dialog:
const dialog = document.getElementById('my-dialog');
const trigger = document.getElementById('open-dialog');

trigger.addEventListener('click', () => {
  dialog.showModal();
  // Focus first focusable element
  dialog.querySelector('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')?.focus();
});

dialog.addEventListener('close', () => {
  trigger.focus();  // Restore focus to trigger
});
```

### 3. ARIA Requirements

```tsx
// ✅ Dialog has accessible name (via Dialog.Title or aria-labelledby)
// ✅ Dialog has description (via Dialog.Description or aria-describedby)
// ✅ Overlay is inert (cannot interact with background)

// Radix provides all of this automatically
```

### 4. Escape Key & Close

```tsx
// ✅ Escape key closes dialog (native + Radix handle this)
// ✅ Close button inside dialog
<Dialog.Close aria-label="Close dialog">
  <XIcon />
</Dialog.Close>

// ✅ Click overlay to close (optional but common)
<Dialog.Overlay onClick={() => setOpen(false)} />
```

### 5. Nested Dialogs

```tsx
// ❌ Avoid nested dialogs - use one at a time
// If needed: close parent before opening child
```

### Enforcement (Gate 04)

- Static scan: Flags role="dialog" without proper ARIA
- Runtime: Probes focus trap, focus restoration, initial focus
- Runtime: Verifies escape key closes dialog
- Runtime: Verifies focus returns to trigger on close
