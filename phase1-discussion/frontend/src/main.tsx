import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import Root from './Root.tsx'
import './index.css'
import './appliance.css'
import './console.css'
import './auth.css'
import { installMockApi } from './mock/mockApi'
import { initTheme } from './theme'

// Phase 1 demo: no backend. Every /api call is answered with sample data (src/mock/mockApi.ts).
installMockApi()
initTheme()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
)
