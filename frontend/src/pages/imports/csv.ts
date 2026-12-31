/** The first rows of a CSV text, for a preview. A quoted cell can hold commas and line ends. The
 *  server reads the real file itself. */
export function readCsv(text: string, rows: number): string[][] {
  const found: string[][] = []
  let row: string[] = []
  let cell = ''
  let quoted = false
  const endRow = () => {
    if (row.length > 0 || cell) found.push([...row, cell])
    row = []
    cell = ''
  }
  for (let i = 0; i < text.length && found.length < rows; i++) {
    const c = text.charAt(i)
    if (quoted) {
      if (c !== '"') cell += c
      else if (text.charAt(i + 1) === '"') {
        cell += '"'
        i++
      } else quoted = false
    } else if (c === '"') quoted = true
    else if (c === ',') {
      row.push(cell)
      cell = ''
    } else if (c === '\n') endRow()
    else if (c !== '\r') cell += c
  }
  if (found.length < rows) endRow()
  return found
}
