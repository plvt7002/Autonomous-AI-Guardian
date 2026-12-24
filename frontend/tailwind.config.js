/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "Segoe UI", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "Monaco", "monospace"],
      },
      colors: {
        trace: {
          canvas: "#090A0C",
          well: "#0B0C0E",
          rail: "#0F1115",
          surface: "#161920",
          hover: "#1E222B",
          line: "rgba(255, 255, 255, 0.08)",
          accent: "#6366F1",
          critical: "#EF4444",
          warning: "#F59E0B",
          healthy: "#10B981",
        },
        // Keep legacy aliases pointing to calm neutrals so no stray class turns bright
        soc: {
          bg: "#090A0C",
          panel: "#0F1115",
          card: "#161920",
          border: "rgba(255, 255, 255, 0.08)",
        },
      },
    },
  },
  plugins: [],
};
