/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./**/*.html", "./js/**/*.js", "!./js/vendor/**"],
  theme: {
    extend: {
      colors: {
        // Placeholder club palette (navy + red, common in escrime). Refine against
        // www.stadepoitevin-escrime.fr once real brand colors/assets are available.
        club: {
          navy: "#0b1f3a",
          red: "#c8102e",
          gold: "#c9a227"
        }
      }
    }
  },
  plugins: []
};
