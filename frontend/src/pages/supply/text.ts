import type { DependencyReview, SupplyFinding, SupplyPackage, SupplyProject } from '@/api/supply'
import { pluralize } from '@/lib/format'

export const KIND_LABEL: Record<SupplyProject['kind'], string> = {
  requirements: 'Python requirements file',
  package_lock: 'npm lockfile',
  package_json: 'npm package.json',
  cyclonedx: 'CycloneDX software bill of materials',
}

const ECOSYSTEM: Record<string, string> = { pypi: 'PyPI', npm: 'npm' }
export const ecosystemText = (ecosystem: string | null): string =>
  ecosystem === null ? 'More than one' : (ECOSYSTEM[ecosystem] ?? ecosystem)

/** The version in use, or what the file asks for when that is not one version. */
export const versionText = (p: Pick<SupplyPackage, 'version' | 'requirement'>): string =>
  p.version ?? (p.requirement ? `not pinned (${p.requirement})` : 'not pinned')

export const certainText = (certain: boolean, pinned: boolean): string => {
  if (certain) return 'Certain'
  return pinned
    ? 'May be affected: the version cannot be compared'
    : 'May be affected: the version is not pinned'
}

export const unreadText = (count: number): string =>
  `${pluralize(count, 'advisory record')} could not be read`

/** What to do about it. No fix known and "remove it" are different answers. */
export const fixText = (f: Pick<SupplyFinding, 'fixed_in' | 'kind'>): string => {
  if (f.fixed_in) return `Update to ${f.fixed_in} or later`
  return f.kind === 'malicious' ? 'Remove it: no safe version is listed' : 'No fixed version known'
}

export const REVIEW_LABEL: Record<DependencyReview['flags'][number]['code'], string> = {
  lookalike: 'Name close to another',
  install_script: 'Runs an install script',
  unknown_registry: 'Unknown source',
  new: 'New',
  version_changed: 'Version changed',
  unpinned: 'Not pinned',
}
