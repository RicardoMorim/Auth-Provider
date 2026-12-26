# Visual Hierarchy Tokens

## Spacing System (8px Base Unit)

```css
:root {
  /* Inline spacing (horizontal) */
  --space-inline-0: 0;
  --space-inline-1: 0.5rem;   /* 8px */
  --space-inline-2: 1rem;     /* 16px */
  --space-inline-3: 1.5rem;   /* 24px */
  --space-inline-4: 2rem;     /* 32px */
  --space-inline-5: 2.5rem;   /* 40px */
  --space-inline-6: 3rem;     /* 48px */
  --space-inline-8: 4rem;     /* 64px */
  --space-inline-10: 5rem;    /* 80px */
  --space-inline-12: 6rem;    /* 96px */

  /* Stack spacing (vertical) */
  --space-stack-0: 0;
  --space-stack-1: 0.5rem;    /* 8px */
  --space-stack-2: 1rem;      /* 16px */
  --space-stack-3: 1.5rem;    /* 24px */
  --space-stack-4: 2rem;      /* 32px */
  --space-stack-5: 2.5rem;    /* 40px */
  --space-stack-6: 3rem;      /* 48px */
  --space-stack-8: 4rem;      /* 64px */

  /* Section spacing (responsive) */
  --space-section: clamp(2rem, 5vw, 4rem);
  --space-page: clamp(3rem, 8vw, 6rem);
}
```

## Typography Scale (Major Third Ratio 1.25)

```css
:root {
  /* Fluid typography with clamp() */
  --font-size-xs: clamp(0.75rem, 0.7rem + 0.25vw, 0.875rem);
  --font-size-sm: clamp(0.875rem, 0.825rem + 0.25vw, 1rem);
  --font-size-base: clamp(1rem, 0.9rem + 0.5vw, 1.125rem);
  --font-size-lg: clamp(1.125rem, 1rem + 0.625vw, 1.25rem);
  --font-size-xl: clamp(1.25rem, 1.1rem + 0.75vw, 1.5rem);
  --font-size-2xl: clamp(1.5rem, 1.25rem + 1.25vw, 2rem);
  --font-size-3xl: clamp(1.875rem, 1.5rem + 1.875vw, 3rem);
  --font-size-4xl: clamp(2.25rem, 1.75rem + 2.5vw, 4rem);

  /* Font weights */
  --font-weight-normal: 400;
  --font-weight-medium: 500;
  --font-weight-semibold: 600;
  --font-weight-bold: 700;
  --font-weight-extrabold: 800;

  /* Line heights */
  --line-height-tight: 1.1;
  --line-height-snug: 1.375;
  --line-height-normal: 1.5;
  --line-height-relaxed: 1.625;
  --line-height-loose: 2;
}
```

## Color Hierarchy (Semantic Tokens)

```css
:root {
  /* Text */
  --color-text-primary: var(--color-gray-900);
  --color-text-secondary: var(--color-gray-600);
  --color-text-tertiary: var(--color-gray-400);
  --color-text-inverse: var(--color-white);
  --color-text-on-primary: var(--color-white);
  --color-text-on-accent: var(--color-white);

  /* Backgrounds */
  --color-bg-primary: var(--color-white);
  --color-bg-secondary: var(--color-gray-50);
  --color-bg-tertiary: var(--color-gray-100);
  --color-bg-inverse: var(--color-gray-900);

  /* Borders */
  --color-border-primary: var(--color-gray-200);
  --color-border-secondary: var(--color-gray-300);
  --color-border-focus: var(--color-blue-500);

  /* Actions */
  --color-action-primary: var(--color-blue-600);
  --color-action-primary-hover: var(--color-blue-700);
  --color-action-secondary: var(--color-gray-600);
  --color-action-danger: var(--color-red-600);
  --color-action-success: var(--color-green-600);
  --color-action-warning: var(--color-amber-600);

  /* Status */
  --color-status-info: var(--color-blue-500);
  --color-status-success: var(--color-green-500);
  --color-status-warning: var(--color-amber-500);
  --color-status-error: var(--color-red-500);

  /* Focus ring (WCAG 2.4.13) */
  --color-focus-ring: var(--color-blue-500);
  --focus-ring-width: 2px;
  --focus-ring-offset: 2px;
}
```

## Heading Hierarchy (Enforced)

```tsx
// ✅ Sequential hierarchy
<h1>Main Title</h1>
  <h2>Section</h2>
    <h3>Subsection</h3>
  <h2>Another Section</h2>

// ❌ NEVER skip levels
<h1>Main</h1>
<h3>Skipped h2!</h3>
```

## Enforcement (Gate 04)

- Token validation: Checks spacing/typography/color token completeness
- Static scan: Flags heading level skips
- Static scan: Flags hardcoded spacing/typography/color values
