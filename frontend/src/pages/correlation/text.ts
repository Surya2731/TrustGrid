export const METHOD_WORDS: Record<string, string> = {
  exact_email: 'the same email address',
  confirmed: 'confirmed by an analyst',
  name_match: 'a matching name',
}

export const percent = (value: number) => `${Math.round(value * 100)}%`
