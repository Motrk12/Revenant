import '@testing-library/jest-dom/vitest'

// jsdom has no page to scroll.
window.scrollTo = () => {}
