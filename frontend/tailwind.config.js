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
        canvas: "#111315",
        surface: "#191C1F",
        elevated: "#22262A",
        hover: "#262B30",
        line: "#34393F",
        "line-subtle": "#272B30",
        "line-strong": "#454B53",
        accent: "#B4A17C",
        "accent-bg": "rgba(180, 161, 124, 0.12)",
        "accent-line": "rgba(180, 161, 124, 0.36)",
        ink: {
          primary: "#E9EAEC",
          secondary: "#A0A6AD",
          muted: "#7D848D",
        },
        status: {
          allow: "#529E7A",
          "allow-bg": "rgba(82, 158, 122, 0.12)",
          "allow-line": "rgba(82, 158, 122, 0.34)",
          deny: "#C45B5B",
          "deny-bg": "rgba(196, 91, 91, 0.12)",
          "deny-line": "rgba(196, 91, 91, 0.36)",
          review: "#C4934A",
          "review-bg": "rgba(196, 147, 74, 0.12)",
          "review-line": "rgba(196, 147, 74, 0.36)",
          recovery: "#B4A17C",
          "recovery-bg": "rgba(180, 161, 124, 0.12)",
          "recovery-line": "rgba(180, 161, 124, 0.36)",
          neutral: "#A0A6AD",
          "neutral-bg": "rgba(160, 166, 173, 0.10)",
          "neutral-line": "rgba(160, 166, 173, 0.28)",
        },
      },
      borderRadius: {
        xs: "3px",
        sm: "4px",
        DEFAULT: "6px",
      },
    },
  },
  plugins: [],
};
