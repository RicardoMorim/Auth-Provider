# Fluid Responsive Design

## Modern Approach: Fluid > Fixed Breakpoints

### 1. Mobile-First Base Styles

```css
/* ✅ Base styles for smallest viewport */
.card {
  display: flex;
  flex-direction: column;
  gap: var(--space-stack-sm);
  padding: var(--space-card);
}

/* ✅ Layer complexity with container queries */
.card-container {
  container-type: inline-size;
}

@container (min-width: 400px) {
  .card {
    flex-direction: row;
  }
}
```

### 2. Fluid Typography with clamp()

```css
/* ✅ All font-size tokens MUST use clamp() */
:root {
  --font-size-xs: clamp(0.75rem, 0.7rem + 0.25vw, 0.875rem);
  --font-size-sm: clamp(0.875rem, 0.825rem + 0.25vw, 1rem);
  --font-size-base: clamp(1rem, 0.9rem + 0.5vw, 1.125rem);
  --font-size-lg: clamp(1.125rem, 1rem + 0.625vw, 1.25rem);
  --font-size-xl: clamp(1.25rem, 1.1rem + 0.75vw, 1.5rem);
  --font-size-2xl: clamp(1.5rem, 1.25rem + 1.25vw, 2rem);
  --font-size-3xl: clamp(1.875rem, 1.5rem + 1.875vw, 3rem);
  --font-size-4xl: clamp(2.25rem, 1.75rem + 2.5vw, 4rem);
}

/* Usage */
h1 { font-size: var(--font-size-4xl); }
body { font-size: var(--font-size-base); }
```

### 3. Container Queries Over Viewport Media Queries

```css
/* ✅ Component adapts to its container */
.card-grid {
  container-type: inline-size;
  display: grid;
  gap: var(--space-grid);
  grid-template-columns: 1fr;
}

@container (min-width: 320px) {
  .card-grid { grid-template-columns: repeat(2, 1fr); }
}

@container (min-width: 640px) {
  .card-grid { grid-template-columns: repeat(3, 1fr); }
}

/* ❌ Avoid viewport media queries for components */
@media (min-width: 768px) { ... }  /* Only for page-level layout */
```

### 4. Intrinsic Grids with auto-fit/minmax

```css
/* ✅ Grid sizes itself - no breakpoints needed */
.auto-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr));
  gap: var(--space-grid);
}
```

### 5. Fluid Spacing (No px in Component Styles)

```css
/* ✅ Use token-based fluid spacing */
:root {
  --space-inline-xs: 0.25rem;
  --space-inline-sm: 0.5rem;
  --space-inline-md: 1rem;
  --space-inline-lg: 1.5rem;
  --space-inline-xl: 2rem;
  --space-stack-xs: 0.25rem;
  --space-stack-sm: 0.5rem;
  --space-stack-md: 1rem;
  --space-stack-lg: 1.5rem;
  --space-stack-xl: 2rem;
  --space-section: clamp(2rem, 5vw, 4rem);
}

/* Component styles use tokens only */
.card { padding: var(--space-stack-md); }
.section { margin-block: var(--space-section); }
```

### Enforcement (Gate 04)

- Token validation: All font-size tokens must use clamp()
- Static scan: Flags px in margin/padding/gap in component styles
- Static scan: Flags viewport media queries without container queries
- Static scan: Enforces mobile-first base styles
