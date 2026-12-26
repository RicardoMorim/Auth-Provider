# Form Accessibility Patterns

## Required for Every Form

### 1. Label Association (MANDATORY)

```tsx
// ✅ Explicit label (preferred)
<label htmlFor="email">Email address</label>
<input id="email" type="email" name="email" required />

// ✅ Wrapping label
<label>
  Email address
  <input type="email" name="email" required />
</label>

// ✅ aria-label (when no visible label)
<input aria-label="Search" type="search" name="q" />

// ✅ aria-labelledby
<h2 id="search-heading">Search</h2>
<input aria-labelledby="search-heading" type="search" name="q" />

// ❌ NEVER: placeholder as label
<input placeholder="Email" type="email" name="email" />
```

### 2. Error Messages (MUST be announced)

```tsx
// ✅ Error linked to input via aria-describedby
<label htmlFor="email">Email</label>
<input
  id="email"
  type="email"
  aria-invalid={!!error}
  aria-describedby={error ? "email-error" : undefined}
  name="email"
/>
{error && (
  <div id="email-error" role="alert" aria-live="assertive">
    {error}
  </div>
)}
```

### 3. Required Fields

```tsx
// ✅ Required indicator in label + aria-required
<label htmlFor="email">
  Email address <span aria-hidden="true">*</span>
</label>
<input id="email" type="email" required aria-required="true" />
```

### 4. Field Grouping

```tsx
// ✅ Fieldset + legend for related fields
<fieldset>
  <legend>Shipping address</legend>
  <div>
    <label htmlFor="street">Street</label>
    <input id="street" name="street" />
  </div>
  <div>
    <label htmlFor="city">City</label>
    <input id="city" name="city" />
  </div>
</fieldset>
```

### 5. Autocomplete Attributes

```tsx
// ✅ Help password managers and browsers
<input name="email" type="email" autoComplete="email" />
<input name="current-password" type="password" autoComplete="current-password" />
<input name="new-password" type="password" autoComplete="new-password" />
<input name="street" autoComplete="street-address" />
<input name="postal-code" autoComplete="postal-code" />
```

### 6. Submit Buttons

```tsx
// ✅ Descriptive button text
<button type="submit">Create account</button>
<button type="submit">Save changes</button>
<button type="submit">Search</button>

// ❌ NEVER generic
<button type="submit">Submit</button>
<button type="submit">Click here</button>
```

### Enforcement (Gate 04)

- Static scan: Flags inputs without accessible labels
- Static scan: Flags missing aria-describedby for errors
- Static scan: Flags missing autocomplete attributes
- Runtime: Verifies error announcements via live regions
