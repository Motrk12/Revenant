/** What belongs to this console: how it looks, who may sign in, and what leaves the server. */
import { useConsole } from '../../console'
import { setTheme, useTheme } from '../../theme'
import { address } from '../../routes'
import { MODES } from '../../words'
import { Page } from '../Shell'
import { Choice, Facts, Pane } from '../ui'
import { Accounts } from './Accounts'

export function Settings() {
  const { autoRefresh, setAutoRefresh, config, session, mode } = useConsole()
  const theme = useTheme()
  return (
    <Page title="Settings" under="How this console looks, and who may sign in.">
      <div className="grid">
        <Pane title="Look" span={6} under="Kept in this browser.">
          <div className="stack">
            <Choice
              label="Look"
              value={theme}
              onChange={setTheme}
              options={[
                ['light', 'Light'],
                ['dark', 'Dark'],
              ]}
            />
            <label className="check">
              <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
              Load the pages again every few seconds
            </label>
          </div>
        </Pane>
        <Pane title="Signing in" span={6}>
          <Facts
            rows={[
              ['You', session.auth_required ? 'Network admin' : 'Not signed in, the console is open'],
              ['Operator token', config?.system.operator_auth_enabled ? 'Set' : <span className="warn">Not set</span>],
              ['This browser', session.from_host ? 'On the management server' : 'On another device'],
              ['Mode', <a key="m" href={address('rules')}>{MODES[mode]?.name ?? mode}</a>],
            ]}
          />
          <p className="soft" style={{ marginTop: 12 }}>
            A sign-in ends after 12 hours. Five wrong passwords lock that name for a minute.
          </p>
        </Pane>
        <Accounts />
        <Pane title="What leaves this server" under="Only when somebody presses Explain at an incident, and only if a model is set up for it.">
          <p>
            The explanation is written by a language model. If that is Google Gemini, the title of the incident, the name of the PC, shortened file paths, the
            score and the steps taken are sent to Google. The content of files, certificates and keys never are. The model cannot do anything here: it only
            writes text.
          </p>
        </Pane>
      </div>
    </Page>
  )
}
