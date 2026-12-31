import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { Dialog } from './Dialog'

function Page({ named = false }: { named?: boolean }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button onClick={() => setOpen(true)}>Open it</button>
      <button id="other">Other</button>
      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="Details"
        returnFocus={named ? () => document.getElementById('other') : undefined}
      >
        Text
      </Dialog>
    </>
  )
}

describe('Dialog focus', () => {
  it.each([
    [false, 'Open it'],
    [true, 'Other'],
  ])('moves focus in, and back out on closing (named target: %s)', async (named, expected) => {
    const user = userEvent.setup()
    render(<Page named={named} />)
    await user.click(screen.getByRole('button', { name: 'Open it' }))
    const dialog = await screen.findByRole('dialog', { name: 'Details' })
    expect(dialog).toContainElement(document.activeElement as HTMLElement)
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.getByRole('button', { name: expected })).toHaveFocus())
  })
})
