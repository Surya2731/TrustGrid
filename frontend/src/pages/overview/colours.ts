// The colours of the charts are set for each theme in styles.css, where a test holds them to 3:1
// against the card. Names are written next to every one of them: colour never stands alone.
export const STRENGTH_COLOURS: Record<string, string> = {
  phishing_resistant: 'var(--chart-good)',
  standard: 'var(--chart-low)',
  weak: 'var(--chart-medium)',
  none: 'var(--chart-high)',
}
export const LEVEL_COLOURS: Record<string, string> = {
  critical: 'var(--chart-critical)',
  high: 'var(--chart-high)',
  medium: 'var(--chart-medium)',
  low: 'var(--chart-low)',
  none: 'var(--chart-good)',
}
export const OTHER = 'var(--chart-other)'
