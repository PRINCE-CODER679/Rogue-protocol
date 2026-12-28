/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        canvas: "#070B14",
        surface: "#0D1424",
        elevated: "#131D33",
        hover: "#182440",
        line: "#1E2C4A",
        "line-subtle": "#15213A",
        "line-strong": "#2B3F66",
        accent: "#38BDF8",
        "accent-hover": "#7DD3FC",
        "accent-bg": "rgba(56, 189, 248, 0.12)",
        "accent-line": "rgba(56, 189, 248, 0.42)",
        ink: {
          primary: "#F1F5F9",
          secondary: "#CBD5E1",
          muted: "#94A3B8",
        },
        status: {
          allow: "#10B981",
          "allow-text": "#6EE7B7",
          "allow-bg": "rgba(16, 185, 129, 0.14)",
          "allow-line": "rgba(16, 185, 129, 0.55)",
          deny: "#EF4444",
          "deny-text": "#FCA5A5",
          "deny-bg": "rgba(239, 68, 68, 0.14)",
          "deny-line": "rgba(239, 68, 68, 0.6)",
          review: "#F59E0B",
          "review-text": "#FCD34D",
          "review-bg": "rgba(245, 158, 11, 0.13)",
          "review-line": "rgba(245, 158, 11, 0.58)",
          recovery: "#2DD4BF",
          "recovery-text": "#5EEAD4",
          "recovery-bg": "rgba(45, 212, 191, 0.14)",
          "recovery-line": "rgba(45, 212, 191, 0.55)",
          neutral: "#94A3B8",
          "neutral-bg": "rgba(19, 29, 51, 0.9)",
          "neutral-line": "rgba(43, 63, 102, 0.9)",
        },
      },
      boxShadow: {
        "glow-blue": "0 0 18px -4px rgba(56, 189, 248, 0.38)",
        "glow-amber": "0 0 16px -4px rgba(245, 158, 11, 0.32)",
        "glow-red": "0 0 18px -4px rgba(239, 68, 68, 0.38)",
        "glow-emerald": "0 0 16px -4px rgba(16, 185, 129, 0.35)",
        "glow-teal": "0 0 16px -4px rgba(45, 212, 191, 0.34)",
        panel: "0 1px 0 0 rgba(255, 255, 255, 0.03) inset, 0 8px 24px -16px rgba(2, 6, 23, 0.85)",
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
          "0%, 100%": { opacity: "1", boxShadow: "0 0 0 0 rgba(16, 185, 129, 0.45)" },
          "50%": { opacity: "0.72", boxShadow: "0 0 0 5px rgba(16, 185, 129, 0)" },
        },
      },
    },
  },
  plugins: [],
};
