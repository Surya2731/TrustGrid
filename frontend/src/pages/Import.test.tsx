import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import * as files from '@/lib/download'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'
import { readCsv } from './imports/csv'
import { LAYOUTS } from './imports/layouts'

const report = (extra = {}) => ({
  id: 'imp-1',
  import_type: 'identities',
  format: 'csv',
  source_format: 'generic',
  source: null,
  status: 'completed',
  filename: 'people.csv',
  file_sha256: 'abc',
  size_bytes: 100,
  rows_total: 3,
  created: 3,
  updated: 0,
  unchanged: 0,
  failed: 0,
  neutralized_cells: 0,
  strict: false,
  synthetic: false,
  errors: [],
  errors_truncated: false,
  created_by: 'u',
  created_at: '2026-11-18T10:00:00Z',
  finished_at: '2026-11-18T10:00:01Z',
  ...extra,
})
const csv = (name = 'people.csv') =>
  new File(['source,external_id,name\nidp,a@x.test,Ann\nidp,b@x.test,Bob\n'], name, {
    type: 'text/csv',
  })

describe('UI-10 import wizard', () => {
  beforeEach(() => {
    prefs.setOrganization('org-a') // with several organizations, an import must say which
    signedInAs(makeUser('analyst'))
    server.use(...overviewHandlers())
  })

  it('UI-10-T01 a valid file is previewed, uploaded and its counts shown', async () => {
    let seen: { url: URL; type: string | null; body: string } | null = null
    server.use(
      http.post(`${API}/imports`, async ({ request }) => {
        seen = {
          url: new URL(request.url),
          type: request.headers.get('content-type'),
          body: await request.text(),
        }
        return HttpResponse.json(report(), { status: 202 })
      }),
    )
    renderApp('/import')
    const user = userEvent.setup()
    await user.upload(await screen.findByLabelText('2. Choose the file'), csv())
    const preview = await screen.findByRole('table', { name: 'File preview' })
    expect(within(preview).getByText('Ann')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '3. Import' }))
    const result = await screen.findByText('completed')
    expect(result).toBeInTheDocument()
    expect(screen.getByText('Created').nextSibling).toHaveTextContent('3')
    expect(seen!.url.searchParams.get('import_type')).toBe('identities')
    expect(seen!.url.searchParams.get('filename')).toBe('people.csv')
    expect(seen!.type).toBe('text/csv')
    expect(seen!.body).toContain('Ann')
  })

  it('UI-10-T02 rows that failed are listed with the field and the problem', async () => {
    server.use(
      http.post(`${API}/imports`, () =>
        HttpResponse.json(
          report({
            status: 'completed_with_errors',
            created: 1,
            failed: 2,
            errors: [
              {
                row: 2,
                field: 'external_id',
                code: 'required',
                message: 'external_id is required',
              },
              { row: 3, field: null, code: 'invalid', message: 'Row is not valid' },
            ],
          }),
          { status: 202 },
        ),
      ),
    )
    renderApp('/import')
    const user = userEvent.setup()
    await user.upload(await screen.findByLabelText('2. Choose the file'), csv())
    await user.click(screen.getByRole('button', { name: '3. Import' }))
    const table = await screen.findByRole('table', { name: 'Row errors' })
    expect(within(table).getByText('external_id is required')).toBeInTheDocument()
    expect(within(table).getAllByRole('row')).toHaveLength(3)
    expect(screen.getByText('completed with errors')).toBeInTheDocument()
  })

  it('UI-10-T03 a file that is not csv or json is blocked before anything is sent', async () => {
    let sent = false
    server.use(http.post(`${API}/imports`, () => ((sent = true), HttpResponse.json(report()))))
    renderApp('/import')
    const user = userEvent.setup({ applyAccept: false })
    await user.upload(
      await screen.findByLabelText('2. Choose the file'),
      new File(['MZ'], 'setup.exe'),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Only .csv and .json files can be imported.',
    )
    expect(screen.getByRole('button', { name: '3. Import' })).toBeDisabled()
    expect(sent).toBe(false)
  })

  it('only offers the layouts that fit the kind of data, and sends strict when asked', async () => {
    let url: URL | null = null
    server.use(
      http.post(
        `${API}/imports`,
        ({ request }) => (
          (url = new URL(request.url)),
          HttpResponse.json(report({ strict: true }))
        ),
      ),
    )
    renderApp('/import')
    const user = userEvent.setup()
    await user.selectOptions(await screen.findByLabelText('Kind of data'), 'permissions')
    expect(screen.getByLabelText('File layout').querySelectorAll('option')).toHaveLength(1)
    await user.selectOptions(screen.getByLabelText('Kind of data'), 'mfa')
    expect(screen.getByLabelText('File layout').querySelectorAll('option')).toHaveLength(3)
    await user.selectOptions(screen.getByLabelText('File layout'), 'entra_id')
    await user.click(screen.getByLabelText(/Reject the whole file/))
    await user.upload(
      screen.getByLabelText('2. Choose the file'),
      new File(['{"value":[]}'], 'm.json', { type: 'application/json' }),
    )
    await user.click(screen.getByRole('button', { name: '3. Import' }))
    await screen.findByText('Result')
    expect(url!.searchParams.get('import_type')).toBe('mfa')
    expect(url!.searchParams.get('source_format')).toBe('entra_id')
    expect(url!.searchParams.get('strict')).toBe('true')
  })

  it('IDN-12 offers an HR roster in our own layout only, and sends it as hr', async () => {
    let url: URL | null = null
    server.use(
      http.post(
        `${API}/imports`,
        ({ request }) => ((url = new URL(request.url)), HttpResponse.json(report({}))),
      ),
    )
    renderApp('/import')
    const user = userEvent.setup()
    await user.selectOptions(await screen.findByLabelText('Kind of data'), 'hr')
    expect(screen.getByLabelText('File layout').querySelectorAll('option')).toHaveLength(1)
    expect(screen.getByText(/never stored/)).toBeInTheDocument() // pay, address and the like are ignored
    await user.upload(
      screen.getByLabelText('2. Choose the file'),
      new File(['employee_id,name,email\nE1,Ana,ana@x.test\n'], 'hr.csv', { type: 'text/csv' }),
    )
    await user.click(screen.getByRole('button', { name: '3. Import' }))
    await screen.findByText('Result')
    expect(url!.searchParams.get('import_type')).toBe('hr')
    expect(url!.searchParams.get('source_format')).toBe('generic')
  })

  it('TRM-01 offers integrations in our own layout only, and sends them as integrations', async () => {
    let url: URL | null = null
    server.use(
      http.post(
        `${API}/imports`,
        ({ request }) => ((url = new URL(request.url)), HttpResponse.json(report({}))),
      ),
    )
    renderApp('/import')
    const user = userEvent.setup()
    await user.selectOptions(await screen.findByLabelText('Kind of data'), 'integrations')
    expect(screen.getByLabelText('File layout').querySelectorAll('option')).toHaveLength(1)
    expect(screen.getByText(/never a secret/)).toBeInTheDocument()
    await user.upload(
      screen.getByLabelText('2. Choose the file'),
      new File(['source,external_id,vendor,name\ng,c1,Zoom,Zoom\n'], 'apps.csv', {
        type: 'text/csv',
      }),
    )
    await user.click(screen.getByRole('button', { name: '3. Import' }))
    await screen.findByText('Result')
    expect(url!.searchParams.get('import_type')).toBe('integrations')
    expect(url!.searchParams.get('source_format')).toBe('generic')
  })

  it.each(['infrastructure', 'people'] as const)(
    'TRM-12-T03 IDN-13 explains the columns of %s, gives an example and sends it',
    async (type) => {
      let url: URL | null = null
      server.use(
        http.post(
          `${API}/imports`,
          ({ request }) => ((url = new URL(request.url)), HttpResponse.json(report({}))),
        ),
      )
      renderApp('/import')
      const user = userEvent.setup()
      await user.selectOptions(await screen.findByLabelText('Kind of data'), type)
      expect(screen.getByLabelText('File layout').querySelectorAll('option')).toHaveLength(1)
      const layout = LAYOUTS[type]
      const main = document.querySelector('main')
      for (const [column] of [...layout.required, ...layout.optional])
        expect(main).toHaveTextContent(column)
      expect(main).toHaveTextContent('Any other column is ignored and never stored')
      const example = screen.getByRole('region', { name: 'Example file' })
      expect(example).toHaveTextContent(layout.example.split('\n')[1]!)
      await user.upload(screen.getByLabelText('2. Choose the file'), csv('list.csv'))
      await user.click(screen.getByRole('button', { name: '3. Import' }))
      await screen.findByText('Result')
      expect(url!.searchParams.get('import_type')).toBe(type)
      expect(url!.searchParams.has('source_format')).toBe(false) // the server refuses one here
      expect(url!.searchParams.has('source')).toBe(false)
    },
  )

  it.each(Object.entries(LAYOUTS))('the example of %s fits its own columns', (_, layout) => {
    const [head, ...rows] = readCsv(layout.example, 9)
    const required = layout.required.map(([name]) => name)
    const known = [...required, ...layout.optional.map(([name]) => name)]
    expect(head).toEqual(expect.arrayContaining(required))
    expect(known).toEqual(expect.arrayContaining(head!))
    expect(rows.length).toBeGreaterThan(0)
    for (const row of rows) expect(row).toHaveLength(head!.length)
  })

  it('IDN-13 says what happens to personal values, and asks for no other personal column', async () => {
    renderApp('/import?type=people')
    expect(
      await screen.findByText(/turned into keyed fingerprints and never stored readable/),
    ).toHaveTextContent(/device, phone, payment account and resume text/i)
    expect(document.querySelector('main')).not.toHaveTextContent(
      /nationality|birth|photo|gender|passport|religion|marital/i,
    )
  })

  it('reads a quoted cell in the preview as one cell, and cuts a very long one', async () => {
    expect(readCsv('a,b\r\n1,"x, ""y""\nz"\n\n2,\n3', 9)).toEqual([
      ['a', 'b'],
      ['1', 'x, "y"\nz'],
      ['2', ''],
      ['3'],
    ])
    expect(readCsv('a\n1\n2\n3', 2)).toHaveLength(2)
    renderApp('/import?type=people')
    await userEvent
      .setup()
      .upload(
        await screen.findByLabelText('2. Choose the file'),
        new File([`reference,resume_text\nC-1,"${'long, '.repeat(200)}"\n`], 'p.csv'),
      )
    const preview = await screen.findByRole('table', { name: 'File preview' })
    const cells = within(preview).getAllByRole('cell')
    expect(cells).toHaveLength(2)
    expect(cells[1]!.textContent!.length).toBeLessThan(90)
  })

  it('downloads the example as a file', async () => {
    const save = vi.spyOn(files, 'download').mockImplementation(() => undefined)
    renderApp('/import?type=people')
    await userEvent
      .setup()
      .click(await screen.findByRole('button', { name: 'Download the example' }))
    expect(save).toHaveBeenCalledWith(expect.any(Blob), 'people-example.csv')
    save.mockRestore()
  })

  it('opens on the kind named in the address, and ignores one that does not exist', async () => {
    const { unmount } = renderApp('/import?type=infrastructure')
    expect(await screen.findByLabelText('Kind of data')).toHaveValue('infrastructure')
    unmount()
    renderApp('/import?type=__proto__')
    expect(await screen.findByLabelText('Kind of data')).toHaveValue('identities')
  })

  it('asks staff to choose an organization first when there are several', async () => {
    prefs.setOrganization(null)
    renderApp('/import')
    expect(await screen.findByText(/More than one organization exists/)).toBeInTheDocument()
    await userEvent
      .setup()
      .selectOptions(
        await screen.findByRole('combobox', { name: 'Organization' }),
        'Contoso Health',
      )
    expect(screen.queryByText(/More than one organization exists/)).not.toBeInTheDocument()
  })
})
