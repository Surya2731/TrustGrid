/** Goes with the link from the guided demo to an incident, not in the address: a link that somebody
 *  copies leads nobody else "back". */
export interface FromDemo {
  from: 'demo'
  /** The organization that was chosen before; null is all of them. */
  organization: string | null
}

export const fromDemo = (organization: string | null): FromDemo => ({ from: 'demo', organization })

export const readFromDemo = (state: unknown): FromDemo | null =>
  (state as Partial<FromDemo> | null)?.from === 'demo' ? (state as FromDemo) : null
