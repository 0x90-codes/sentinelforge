/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          950: "#06090f",
          900: "#0a1019",
          850: "#0c131f",
          800: "#111a29",
          700: "#172236",
        },
        line: "#1e2a3d",
        accent: "#22d3ee",
        violet: "#a78bfa",
      },
      fontFamily: {
        sans: [
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "Segoe UI",
          "Roboto",
          "sans-serif",
        ],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      boxShadow: {
        glow: "0 0 40px rgba(34, 211, 238, 0.08)",
      },
    },
  },
  plugins: [],
};
