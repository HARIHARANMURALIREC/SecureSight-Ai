/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          950: "#070A0F",
          900: "#0B1018",
          800: "#121A24",
          700: "#1A2433",
        },
        cyan: {
          glow: "#22D3EE",
        },
      },
      fontFamily: {
        display: ["Outfit", "ui-sans-serif", "system-ui"],
        sans: ["IBM Plex Sans", "ui-sans-serif", "system-ui"],
        mono: ["IBM Plex Mono", "ui-monospace", "monospace"],
      },
      boxShadow: {
        glow: "0 0 40px rgba(34, 211, 238, 0.12)",
      },
    },
  },
  plugins: [],
};
