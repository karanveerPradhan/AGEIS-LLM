/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        background: '#0b0f14',
        surface: '#111820',
        card: '#151e28',
        border: '#233040',
        foreground: '#e6edf3',
        muted: '#8b98a5',
        primary: { DEFAULT: '#3fb27f', soft: 'rgba(63,178,127,0.12)' },
        warn: '#e0a83c',
        danger: '#e0574f',
      },
      fontFamily: {
        sans: ['"Inter"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 40px rgba(63,178,127,0.08)',
      },
    },
  },
  plugins: [],
};
