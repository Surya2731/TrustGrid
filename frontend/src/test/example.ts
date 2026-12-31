// Answers made from the API's own document (openapi.json), so that every page has something to show
// in a test, a page that does not exist yet included. Two of everything in a list.
import { http, HttpResponse } from 'msw'
import document from '../../openapi.json'
import { uid } from './incidents'

interface Schema {
  $ref?: string
  type?: string
  enum?: unknown[]
  const?: unknown
  format?: string
  anyOf?: Schema[]
  oneOf?: Schema[]
  allOf?: Schema[]
  properties?: Record<string, Schema>
  items?: Schema
  prefixItems?: Schema[]
  additionalProperties?: Schema | boolean
  minimum?: number
}
interface Operation {
  responses: Record<string, { content?: Record<string, { schema?: Schema }> }>
}

const schemas = document.components.schemas as unknown as Record<string, Schema>
const DEEPEST = 12

const text = (name: string, n: number): string => {
  if (name === 'organization_id') return n % 2 ? 'org-a' : 'org-b'
  if (name === 'id' || name.endsWith('_id')) return uid(n)
  if (name.includes('email')) return `person${n}@example.test`
  if (name.endsWith('_at') || name === 'at' || name === 'ts') return '2026-11-10T12:00:00Z'
  return `${name.replaceAll('_', ' ') || 'text'} ${n}`
}

/** One believable value for a schema. `n` tells the entries of a list apart. */
export const example = (schema: Schema, name = '', n = 1, depth = 0): unknown => {
  if (schema.$ref) return example(schemas[schema.$ref.split('/').at(-1)!]!, name, n, depth)
  if (schema.const !== undefined) return schema.const
  if (schema.enum) return schema.enum[(n - 1) % schema.enum.length]
  const choices = schema.anyOf ?? schema.oneOf ?? schema.allOf
  if (choices) return example(choices.find((c) => c.type !== 'null') ?? {}, name, n, depth)
  switch (schema.type) {
    case 'string':
      return schema.format === 'date-time'
        ? '2026-11-10T12:00:00Z'
        : schema.format === 'date'
          ? '2026-11-10'
          : text(name, n)
    case 'integer':
    case 'number':
      return Math.max(schema.minimum ?? 0, n + 1)
    case 'boolean':
      return n % 2 === 1
    case 'array':
      if (schema.prefixItems)
        return schema.prefixItems.map((item, i) => example(item, name, i + 1, depth + 1))
      return depth > DEEPEST
        ? []
        : [1, 2].map((i) => example(schema.items ?? {}, name.replace(/s$/, ''), i, depth + 1))
    case 'object': {
      if (depth > DEEPEST) return {}
      const made = Object.fromEntries(
        Object.entries(schema.properties ?? {}).map(([key, value]) => [
          key,
          example(value, key, n, depth + 1),
        ]),
      )
      if (!schema.properties && typeof schema.additionalProperties === 'object')
        for (const key of ['critical', 'high'])
          made[key] = example(schema.additionalProperties, key, n, depth + 1)
      if ('items' in made && 'total' in made)
        Object.assign(made, { total: 2, page: 1, page_size: 25 })
      return made
    }
    default:
      return `${name} ${n}`
  }
}

/** Every GET of the API that answers with JSON. Later handlers of a test come first. */
export const exampleHandlers = () =>
  Object.entries(document.paths as unknown as Record<string, { get?: Operation }>)
    // An address with a parameter would also catch its neighbour: /incidents/metrics.
    .sort(([a], [b]) => a.split('{').length - b.split('{').length)
    .flatMap(([path, { get }]) => {
      const schema = get?.responses['200']?.content?.['application/json']?.schema
      return schema
        ? [
            http.get(path.replace(/\{(\w+)\}/g, ':$1'), () =>
              HttpResponse.json(example(schema) as Record<string, unknown>),
            ),
          ]
        : []
    })
