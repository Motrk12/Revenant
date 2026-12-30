/** "Needs you": everything that waits for a person, with the button that settles it. */
import { useConsole } from '../console'
import { needsYou } from '../needs'
import { Decide, useDecide } from './decisions'

const MOST = 6

export function Needs() {
  const known = useConsole()
  const decide = useDecide()
  const needs = needsYou(known)
  return (
    <>
      {decide.answer}
      {needs.length === 0 ? (
        <p>
          <span className="good">Nothing.</span> Every PC is watched and backed up, and no step waits for a decision.
        </p>
      ) : (
        <div className="list">
          {needs.slice(0, MOST).map((need) => (
            <div key={need.id}>
              <div>
                <h3 className={need.incidents ? undefined : need.tone}>{need.title}</h3>
                <p className="soft">
                  {need.text} {need.incidents?.length === 1 && <a href={need.to}>{need.toLabel}</a>}
                </p>
              </div>
              {need.incidents?.length === 1 ? (
                <Decide incident={need.incidents[0]} decide={decide} />
              ) : (
                need.to && (
                  <a className="btn" href={need.to}>
                    {need.toLabel}
                  </a>
                )
              )}
            </div>
          ))}
          {needs.length > MOST && <p className="soft">And {needs.length - MOST} more. They move up as these are settled.</p>}
        </div>
      )}
    </>
  )
}
