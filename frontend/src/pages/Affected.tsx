import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField, TextField } from '@/components/ui/Field'
import { EmptyState } from '@/components/ui/States'
import { Answers } from './affected/Answers'
import {
  AS_KIND,
  ECOSYSTEMS,
  KINDS,
  KIND_LABEL,
  guessKinds,
  problemWith,
  readPackage,
  supplyQuery,
} from './affected/question'
import type { Ecosystem, Kind } from './affected/question'
import { ecosystemText } from './supply/text'

interface Asked {
  text: string
  /** null: not chosen by a person, so the text decides, and it can be asked in two ways. */
  kind: Kind | null
  ecosystem: Ecosystem | ''
}

const askedIn = (params: URLSearchParams): Asked => ({
  text: params.get('q') ?? '',
  kind: KINDS.find((k) => k === params.get('type')) ?? null,
  ecosystem: ECOSYSTEMS.find((e) => e === params.get('ecosystem')) ?? '',
})

const kindsOf = ({ kind, text }: Pick<Asked, 'kind' | 'text'>): Kind[] =>
  kind ? [kind] : guessKinds(text)

/** How the text is understood, so a wrong reading is seen before the answer is believed. */
const readAs = (kinds: Kind[], text: string): string => {
  if (!text.trim()) return 'For example: Zapier, lodash@4.17.20 or CVE-2024-34069'
  const asPackage = kinds.includes('package') ? readPackage(text) : null
  const named = asPackage
    ? `the package ${asPackage.name}, ${asPackage.version ? `version ${asPackage.version}` : 'any version'}`
    : ''
  const readings = kinds.map((k) => (k === 'package' && named ? named : AS_KIND[k]))
  return `Looked up as ${readings.join(' and as ')}`
}

export function AffectedPage() {
  const [params, setParams] = useSearchParams()
  const asked = askedIn(params)
  const [form, setForm] = useState(asked)
  const [tried, setTried] = useState(false)
  const [seen, setSeen] = useState(params.toString())
  if (params.toString() !== seen) {
    // The address changed: asked here, or the Back button.
    setSeen(params.toString())
    setForm(asked)
    setTried(false)
  }
  const kinds = kindsOf(form)
  const problem = kinds.map((k) => problemWith(k, form.text)).find((p) => p !== null) ?? null

  const ask = (kind: Kind | null, text: string, ecosystem: Ecosystem | '') => {
    const next = new URLSearchParams({ q: text.trim() })
    if (kind) next.set('type', kind)
    if (ecosystem && kindsOf({ kind, text }).includes('package')) next.set('ecosystem', ecosystem)
    setParams(next)
  }

  const text = asked.text.trim()
  const kindsAsked = kindsOf(asked)
  const refused = kindsAsked.map((k) => problemWith(k, text)).find((p) => p !== null) ?? null
  const supplyKind = kindsAsked.find((k) => k !== 'vendor') ?? null
  const canAsk = text !== '' && !refused
  // Every advisory id has a number in it, so a plain name is not offered as one.
  const others = KINDS.filter(
    (k) =>
      !kindsAsked.includes(k) && !problemWith(k, text) && (k !== 'advisory' || /\d/.test(text)),
  )

  return (
    <>
      <PageHeader
        title="Are we affected?"
        description="A vendor was breached, or a package turned out to be bad. Ask here whether it is in use, where, and who owns it."
      />
      <form
        role="search"
        aria-label="Ask whether we are affected"
        className="mb-6 rounded-lg border border-border bg-surface p-4"
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          setTried(true)
          if (!problem) ask(form.kind, form.text, form.ecosystem)
        }}
      >
        <div className="flex flex-wrap items-start gap-3">
          <TextField
            className="min-w-0 flex-[1_1_18rem]"
            label="Vendor, package, CVE or advisory id"
            type="search"
            autoComplete="off"
            maxLength={255}
            value={form.text}
            hint={readAs(kinds, form.text)}
            error={tried && problem ? problem : undefined}
            onChange={(e) => {
              setTried(false)
              setForm({ ...form, text: e.target.value })
            }}
          />
          {kinds.includes('package') && form.text.trim() !== '' && (
            <SelectField
              label="Packages from"
              value={form.ecosystem}
              onChange={(e) =>
                setForm({ ...form, ecosystem: e.target.value as Asked['ecosystem'] })
              }
            >
              <option value="">Anywhere</option>
              {ECOSYSTEMS.map((e) => (
                <option key={e} value={e}>
                  {ecosystemText(e)}
                </option>
              ))}
            </SelectField>
          )}
          <Button type="submit" variant="primary" className="sm:mt-[25px]">
            Check
          </Button>
        </div>
        <fieldset className="mt-3">
          <legend className="text-sm font-medium">What is it?</legend>
          <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
            {([null, ...KINDS] as const).map((k) => (
              <label key={k ?? 'auto'} className="flex min-h-8 items-center gap-2 text-sm">
                <input
                  type="radio"
                  name="kind"
                  value={k ?? 'auto'}
                  checked={form.kind === k}
                  onChange={() => {
                    setTried(false)
                    setForm({ ...form, kind: k })
                  }}
                />
                {k ? KIND_LABEL[k] : 'Work it out from the text'}
              </label>
            ))}
          </div>
        </fieldset>
      </form>
      <Answers
        vendor={canAsk && kindsAsked.includes('vendor') ? text : null}
        supply={canAsk && supplyKind ? supplyQuery(supplyKind, text, asked.ecosystem) : null}
        supplyKind={supplyKind ?? 'package'}
        onVendor={(name) => ask('vendor', name, '')}
      />
      {!text ? (
        <EmptyState title="Ask a question">
          The answer covers the integrations and the dependency lists loaded in TRUSTGRID.
        </EmptyState>
      ) : (
        refused && <EmptyState title="That cannot be looked up">{refused}</EmptyState>
      )}
      {text && others.length > 0 && (
        <div className="mt-5 flex flex-wrap items-center gap-2 text-sm text-muted">
          <span className="wrap-anywhere">
            This was looked up as {kindsAsked.map((k) => AS_KIND[k]).join(' and as ')}. Meant
            something else?
          </span>
          {others.map((k) => (
            <Button key={k} onClick={() => ask(k, text, '')}>
              Ask as {AS_KIND[k]}
            </Button>
          ))}
        </div>
      )}
    </>
  )
}
