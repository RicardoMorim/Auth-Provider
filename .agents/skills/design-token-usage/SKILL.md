# Design Token Usage

## Rule: Never hardcode design values

All colors, spacing, typography, shadows, durations, easings, and z-indices MUST come from design tokens.

### Token Hierarchy (Three Layers)

1. **Primitive** (`primitive/` or `options/`) - Raw values without context
   - `color/blue/500: "#3b82f6"`
   - `space/4: "16px"`
   - `duration/200: "200ms"`

2. **Semantic** (`semantic/` or `decisions/`) - Role-based aliases referencing primitives
   - `color/action-primary: "{color/blue/500}"`
   - `space/stack-md: "{space/4}"`
   - `duration/transition: "{duration/200}"`

3. **Component** (`component/`) - Component-specific contracts referencing semantic
   - `button/primary/background: "{color/action-primary}"`
   - `card/padding: "{space/stack-md}"`

### Usage in Code

```tsx
// ❌ BAD - Hardcoded values
<div style={{ color: "#3b82f6", padding: "16px", transition: "200ms" }} />

// ✅ GOOD - Token references (via CSS custom properties)
<div className="token-text-primary token-space-stack-md token-transition-normal" />

// ✅ GOOD - Via styled-components / CSS-in-JS
const StyledDiv = styled.div`
  color: var(--color-text-primary);
  padding: var(--space-stack-md);
  transition: var(--transition-normal);
`
```

### Enforcement

- Gate 01: Static scan bans hardcoded values (colors, px spacing, ms durations)
- Gate 04: Token file validation ensures three-layer architecture
- Skills: This guide is installed as `design-token-usage` skill for agents
