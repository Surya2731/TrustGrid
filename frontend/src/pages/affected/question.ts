// What was typed, and what it could be. One box takes a vendor, a package or an id.
import type { Query } from '@/api/client'

export type Kind = 'vendor' | 'package' | 'advisory'
export const KINDS: readonly Kind[] = ['vendor', 'package', 'advisory']
export const KIND_LABEL: Record<Kind, string> = {
  vendor: 'Vendor',
  package: 'Package',
  advisory: 'CVE or advisory id',
}
export const AS_KIND: Record<Kind, string> = {
  vendor: 'a vendor',
  package: 'a package',
  advisory: 'a CVE or advisory id',
}

export const ECOSYSTEMS = ['npm', 'pypi'] as const
export type Ecosystem = (typeof ECOSYSTEMS)[number]

const NAME = /^(@[\w.~-]+\/)?[\w.~-]+$/
// One version, as pip and npm write them: 4.17.20, 2.0.0rc1, 1.0.0-beta.2, 1!2.0+local.1.
const VERSION =
  /^v?(\d+!)?\d+(\.\d+)*([-+][\da-z.+-]*[\da-z]|[-_.]?(a|b|c|rc|alpha|beta|pre|preview|post|rev|r|dev)[\da-z.+_-]*)?$/i
const WILDCARD = /(^|\.)[x*](?=$|[.+-])/i // 4.17.x is every 4.17, not one version
const LOOKS_LIKE_VERSION = /^[v^~<>=]*\d[\w.*+!-]*$|^(latest|next|\*)$/i
const LIMIT = { name: 214, version: 64 } // the server's own

export interface PackageQuestion {
  name: string
  version: string | null
}

/** Copied out of a mail or a chat: quotes around it, a comma after it, dashes of another kind,
 *  characters nobody sees. Left in, a package in use would not be found. */
const tidy = (text: string): string =>
  text
    .replace(/[\u200b-\u200d\u2060\ufeff]/g, '')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .trim()
    .replace(/^["'`]+|["'`,;.]+$/g, '')

/** "lodash", "lodash@4.17.20", "requests==2.31.0" or "requests 2.31.0". Null when it is not a
 *  package: a range, say, which looked up as a name would come back as a false "not affected". */
export function readPackage(text: string): PackageQuestion | null {
  const trimmed = tidy(text)
  const split = /^(\S+?)(?:\s*={2,3}\s*|@|\s+)(\S+)$/.exec(trimmed)
  const [name, version] = split?.[1] ? [split[1], split[2] ?? ''] : [trimmed, null]
  if (!NAME.test(name) || name.length > LIMIT.name) return null
  if (version === null) return { name, version }
  if (version.length > LIMIT.version || WILDCARD.test(version) || !VERSION.test(version))
    return null
  return { name, version: version.replace(/^v/i, '') }
}

const SEP = '[\\s:_-]'
const NUMBERED = new RegExp(`^(CVE|PYSEC|MAL)${SEP}*(\\d{4})${SEP}+(\\d+)$`, 'i')
const GHSA = new RegExp(`^(GHSA)${SEP}+(\\w{4})${SEP}+(\\w{4})${SEP}+(\\w{4})$`, 'i')

/** An id as the advisories write it, also when typed as "CVE 2024-34069". Null when it is only
 *  part of an id, or more than one. */
export function readAdvisory(text: string): string | null {
  const id = tidy(text)
  const parts = NUMBERED.exec(id) ?? GHSA.exec(id)
  if (parts) return parts.slice(1).join('-')
  return !id || /\s/.test(id) || /^(CVE|PYSEC|MAL|GHSA)([\d:_-]|$)/i.test(id) ? null : id
}

const ADVISORY =
  /^((CVE|GHSA|PYSEC)([\s\d:_-]|$)|(MAL|OSV|GO|RUSTSEC)[\s-]\d{4}[\s-]\d|BIT-.+-\d{4}-\d+$|SNYK-[A-Z]+-.+-\d+$)/i

/** What the text could be. Often a vendor and a package alike, and only the person knows which:
 *  then both are asked, because the wrong one comes back as "not found", which reads as safe. */
export function guessKinds(text: string): Kind[] {
  const trimmed = tidy(text)
  if (ADVISORY.test(trimmed)) return ['advisory']
  const words = trimmed.split(/\s+/)
  // Only a package is written like this, also when what follows is not one version: that is
  // refused with a reason instead of being looked up as a vendor nobody has.
  if (/^@|.@|[<>=^~]=|[<>]/.test(trimmed)) return ['package']
  if (words.length === 1 && trimmed.includes('/')) return ['package']
  if (readPackage(trimmed)) return ['vendor', 'package']
  if (words.length === 2 && LOOKS_LIKE_VERSION.test(words[1] ?? '')) return ['package']
  return ['vendor']
}

/** What is wrong with the text for this kind of question, or null when it can be asked. */
export function problemWith(kind: Kind, text: string): string | null {
  if (!text.trim()) return 'Type a vendor, a package or an advisory id.'
  if (kind === 'package' && !readPackage(text))
    return 'Give a package name, or a name and one full version such as lodash@4.17.20. A range such as >=4 or 4.17.x cannot be looked up.'
  if (kind === 'advisory' && !readAdvisory(text)) return 'Give one id, such as CVE-2024-34069.'
  return null
}

/** The query for GET /supply/affected. */
export function supplyQuery(kind: Kind, text: string, ecosystem: Ecosystem | ''): Query | null {
  if (kind === 'vendor' || problemWith(kind, text)) return null
  if (kind === 'advisory') return { advisory: readAdvisory(text) }
  const asked = readPackage(text)
  return asked && { package: asked.name, version: asked.version, ecosystem }
}
