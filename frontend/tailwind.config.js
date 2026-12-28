/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        canvas: "rgb(var(--as-canvas) / <alpha-value>)",
        surface: "rgb(var(--as-surface) / <alpha-value>)",
        elevated: "rgb(var(--as-elevated) / <alpha-value>)",
        hover: "rgb(var(--as-hover) / <alpha-value>)",
        line: "rgb(var(--as-line) / <alpha-value>)",
        "line-strong": "rgb(var(--as-line-strong) / <alpha-value>)",
        ink: "rgb(var(--as-ink) / <alpha-value>)",
        "ink-secondary": "rgb(var(--as-ink-secondary) / <alpha-value>)",
        "ink-muted": "rgb(var(--as-ink-muted) / <alpha-value>)",
        accent: "rgb(var(--as-accent) / <alpha-value>)",
        "accent-hover": "rgb(var(--as-accent-hover) / <alpha-value>)",
        "accent-ink": "rgb(var(--as-accent-ink) / <alpha-value>)",
        "accent-soft": "rgb(var(--as-accent-soft) / <alpha-value>)",
        "accent-line": "rgb(var(--as-accent-line) / <alpha-value>)",
        "ok-ink": "rgb(var(--as-ok-ink) / <alpha-value>)",
        "ok-border": "rgb(var(--as-ok-border) / <alpha-value>)",
        "ok-soft": "rgb(var(--as-ok-soft) / <alpha-value>)",
        "bad-ink": "rgb(var(--as-bad-ink) / <alpha-value>)",
        "bad-border": "rgb(var(--as-bad-border) / <alpha-value>)",
        "bad-soft": "rgb(var(--as-bad-soft) / <alpha-value>)",
        "warn-ink": "rgb(var(--as-warn-ink) / <alpha-value>)",
        "warn-border": "rgb(var(--as-warn-border) / <alpha-value>)",
        "warn-soft": "rgb(var(--as-warn-soft) / <alpha-value>)",
        "rec-ink": "rgb(var(--as-rec-ink) / <alpha-value>)",
        "rec-border": "rgb(var(--as-rec-border) / <alpha-value>)",
        "rec-soft": "rgb(var(--as-rec-soft) / <alpha-value>)",
      },
      boxShadow: {
        panel: "var(--as-shadow-panel)",
      },
      borderRadius: {
        xs: "3px",
        sm: "4px",
        DEFAULT: "6px",
      },
      animation: {
        "fade-in-up": "asFadeInUp 220ms cubic-bezier(0.22, 1, 0.36, 1) both",
        "pulse-soft": "asPulseSoft 2.4s ease-in-out infinite",
      },
      keyframes: {
        asFadeInUp: {
          "0%": { opacity: "0", transform: "translateY(6px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        asPulseSoft: {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.55" },
        },
      },
    },
  },
  plugins: [],
};
