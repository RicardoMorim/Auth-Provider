# Motion Accessibility

## Rule: Every animation MUST respect prefers-reduced-motion

### WCAG Requirements
- **2.2.2 Pause, Stop, Hide**: Auto-playing content >5s needs pause control
- **2.3.1 Three Flashes or Below**: No content flashes >3 times/second
- **prefers-reduced-motion**: Users can disable non-essential motion

### Two Strategies

#### Strategy 1: Opt-in to Motion (Recommended for Non-Essential)

```css
/* Default: NO animation */
.spinner {
  /* static state */
}

@media (prefers-reduced-motion: no-preference) {
  .spinner {
    animation: spin 1s linear infinite;
  }
}

/* For transitions */
.card {
  /* static state */
  transition: none;
}

@media (prefers-reduced-motion: no-preference) {
  .card {
    transition: transform 200ms ease-out, box-shadow 200ms ease-out;
  }
}
```

#### Strategy 2: Slow Down for Reduced Motion (For Essential)

```css
/* Base animation */
.progress-bar {
  animation: progress 2s ease-out forwards;
}

@media (prefers-reduced-motion: reduce) {
  .progress-bar {
    animation-duration: 10s;  /* Slow down, don't remove */
  }
}
```

### Duration Limits (Gate 04)

| Type | Max Duration |
|------|-------------|
| Micro-interactions (button press, toggle, toast) | 500ms |
| Transitions (modal, drawer, tab switch) | 300ms |
| Animations (hero, onboarding) | 5000ms |

### Auto-Play Controls (REQUIRED for >5s)

```tsx
// ✅ Carousel with pause control
<Carousel>
  <Carousel.Content />
  <Carousel.Controls>
    <button aria-label="Pause autoplay" onClick={pause}>
      <PauseIcon />
    </button>
  </Carousel.Controls>
</Carousel>

// ✅ Video with controls
<video controls autoPlay muted playsInline>
  <source src="video.mp4" />
</video>
```

### Easing Standards

```css
/* ✅ Allowed easings */
--easing-linear: linear;
--easing-ease: ease;
--easing-ease-in: ease-in;
--easing-ease-out: ease-out;
--easing-ease-in-out: ease-in-out;
--easing-standard: cubic-bezier(0.4, 0, 0.2, 1);  /* Material standard */

/* ❌ Banned for large/repeated movements */
--easing-spring: cubic-bezier(0.68, -0.55, 0.27, 1.55);  /* Spring/bounce */
--easing-bounce: cubic-bezier(0.68, -0.55, 0.265, 1.55);
```

### Flash Threshold

```css
/* ❌ NEVER flash more than 3 times per second */
/* This applies to ALL users, not just reduced-motion */
```

### Enforcement (Gate 04)

- Static scan: Flags animation/transition without @media (prefers-reduced-motion)
- Static scan: Flags infinite animations without pause control
- Static scan: Flags durations exceeding limits
- Runtime: Verifies prefers-reduced-motion media query exists in CSS
