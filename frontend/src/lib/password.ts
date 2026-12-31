const WORDS = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'

/** A random temporary password made in the browser from the system's secure generator. It is
 *  shown once to the administrator and the user must replace it at first sign-in. */
export function temporaryPassword(length = 16): string {
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  const body = Array.from(bytes, (b) => WORDS[b % WORDS.length]).join('')
  return `${body.slice(0, 5)}-${body.slice(5, 10)}-${body.slice(10)}`
}
