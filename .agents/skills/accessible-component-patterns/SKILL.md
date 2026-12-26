# Accessible Component Patterns

## Rule: Native HTML first, accessible primitives second, hand-rolled ARIA last

### Hierarchy of Preference

1. **Native HTML elements** - `<button>`, `<nav>`, `<main>`, `<dialog>`, `<select>`, `<details>`
2. **Accessible primitive libraries** - Radix UI, React Aria, Headless UI, shadcn/ui
3. **Hand-rolled ARIA** - Only when absolutely necessary, with full keyboard implementation

### Required Patterns

#### Buttons & Links
```tsx
// ✅ Native button (handles keyboard, focus, ARIA automatically)
<button type="button" onClick={handleClick}>Submit</button>

// ✅ Native link (for navigation)
<a href="/settings">Settings</a>

// ❌ NEVER: div with role="button"
<div role="button" onClick={handleClick}>Submit</div>
```

#### Form Labels (REQUIRED)
```tsx
// ✅ Explicit label
<label htmlFor="email">Email</label>
<input id="email" type="email" />

// ✅ aria-label (when no visible label)
<input aria-label="Search" type="search" />

// ✅ aria-labelledby
<h2 id="search-label">Search</h2>
<input aria-labelledby="search-label" type="search" />

// ❌ NEVER: input without accessible name
<input type="email" placeholder="Email" />
```

#### Landmarks (REQUIRED on every page)
```tsx
// ✅ Semantic HTML5 landmarks
<header>...</header>
<nav>...</nav>
<main>...</main>
<aside>...</aside>
<footer>...</footer>

// ✅ ARIA roles (when HTML5 not available)
<div role="banner">...</div>
<div role="navigation">...</div>
<div role="main">...</div>
```

#### Focus Management
```tsx
// ✅ Visible focus indicator (REQUIRED)
:focus-visible {
  outline: 2px solid var(--color-focus-ring);
  outline-offset: 2px;
}

// ✅ Focus trap in modals
// Use Radix Dialog or React Aria Dialog - they handle this

// ✅ Skip link (REQUIRED)
<a href="#main" className="skip-link">Skip to main content</a>
```

#### Live Regions for Dynamic Content
```tsx
// ✅ Toast notifications
<div aria-live="polite" aria-atomic="true" role="status">
  {toastMessage}
</div>

// ✅ Error messages
<div aria-live="assertive" role="alert">
  {errorMessage}
</div>

// ✅ Loading states
<div aria-live="polite" aria-busy="true">
  Loading...
</div>
```

#### Touch Targets (WCAG 2.5.8 - 24×24px minimum)
```css
/* ✅ Minimum touch target */
.button, .link, [role="button"] {
  min-width: 24px;
  min-height: 24px;
}
```

### Enforcement

- Gate 01: Static scan checks for role="button" on non-interactive, missing labels, missing landmarks
- Gate 03: Runtime probes verify focus visibility, touch targets, skip links
- Gate 04: Component pattern validation
