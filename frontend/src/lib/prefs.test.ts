import { pageInside, prefs } from './prefs'

const KEY = 'tg.return'
afterEach(() => vi.restoreAllMocks())

describe('FND-16 the page to return to after single sign-on', () => {
  it('is kept with its query, and read once', () => {
    prefs.keepReturnTo('/identities?class=human&page=2')
    expect(prefs.takeReturnTo()).toBe('/identities?class=human&page=2')
    expect(prefs.takeReturnTo()).toBeNull()
    expect(sessionStorage).toHaveLength(0)
  })

  it.each([
    '//evil.example/x',
    '/\\evil.example',
    '\\\\evil.example',
    '/\t/evil.example',
    '/\n//evil.example',
    '/x/..//evil.example',
    '/%2Fevil.example',
    'https://evil.example/',
    'javascript:alert(1)',
    ' /identities',
    'identities',
    '',
    '/login',
    '/login/admin?x=1',
    '/LOGIN',
    '/%6cogin',
    '/x/../login',
    '/sso/callback?code=1',
    '/%E0%A4%A',
  ])('%j is refused when it is written and when it is read', (path) => {
    sessionStorage.setItem(KEY, '/identities')
    prefs.keepReturnTo(path)
    expect(sessionStorage).toHaveLength(0) // and it does not leave an older one behind
    sessionStorage.setItem(KEY, path)
    expect(prefs.takeReturnTo()).toBeNull()
    expect(sessionStorage).toHaveLength(0)
  })

  it.each(['code', 'state', 'token', 'access_token', 'ID_TOKEN', 'State'])(
    'drops a query that holds %s',
    (name) => {
      expect(pageInside(`/alerts?entity=ann&${name}=secret`)).toBe('/alerts')
      sessionStorage.setItem(KEY, `/alerts?${name}=secret`)
      expect(prefs.takeReturnTo()).toBe('/alerts')
    },
  )

  it('drops what follows a #, and keeps pages whose name only begins like a refused one', () => {
    expect(pageInside('/paths#token=secret')).toBe('/paths')
    expect(pageInside('/logins')).toBe('/logins')
  })

  it('does nothing, and does not fail, when the browser blocks storage', () => {
    for (const method of ['getItem', 'setItem', 'removeItem'] as const)
      vi.spyOn(Storage.prototype, method).mockImplementation(() => {
        throw new DOMException('blocked', 'SecurityError')
      })
    expect(() => prefs.keepReturnTo('/identities')).not.toThrow()
    expect(prefs.takeReturnTo()).toBeNull()
  })
})
