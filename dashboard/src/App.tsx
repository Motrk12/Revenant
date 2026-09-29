import { useEffect, useState } from 'react'

type BackendState = 'checking' | 'ok' | 'down'

// Skeleton only: the endpoint, alert, incident and control views arrive in Prompt 6.
export default function App() {
  const [backend, setBackend] = useState<BackendState>('checking')

  useEffect(() => {
    fetch('/health')
      .then((response) => setBackend(response.ok ? 'ok' : 'down'))
      .catch(() => setBackend('down'))
  }, [])

  return (
    <main>
      <h1>Project Revenant</h1>
      <p>Operator dashboard — skeleton.</p>
      <p>
        Backend: <span className={`status status-${backend}`}>{backend}</span>
      </p>
    </main>
  )
}
