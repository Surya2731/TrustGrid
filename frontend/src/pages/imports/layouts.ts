// The columns of our own layout, in one place. They are the server's; change them there first.

/** Column name, and what goes in it. */
type Column = readonly [name: string, about: string]
export interface Layout {
  about: string
  required: readonly Column[]
  optional: readonly Column[]
  privacy?: string
  example: string
}

export const LAYOUTS: Record<'infrastructure' | 'people', Layout> = {
  infrastructure: {
    about: 'One row is one device. The same name again updates it.',
    required: [
      ['name', 'up to 255 characters'],
      ['kind', 'hypervisor, vpn, firewall, edge, management or other'],
      ['internet_facing', 'true or false'],
    ],
    optional: [
      ['vendor', 'up to 120 characters'],
      ['product', 'up to 120 characters'],
      ['version', 'up to 64 characters'],
      ['environment', 'up to 64 characters, such as production'],
      ['address', 'up to 255 characters'],
      ['owner', 'a person or a team'],
      ['log_source_id', 'the source id its logs are sent in under, as in Collectors'],
      ['known_exploited', 'a list of vulnerability ids known to be used in attacks, at most 50'],
      ['controls', 'a list of waf, virtual_patch, ip_allowlist, segmentation, mfa, ips'],
    ],
    example: `name,kind,internet_facing,vendor,product,version,address,owner,environment,log_source_id,known_exploited,controls
vpn-gw-01,vpn,true,Example Networks,Remote Access Gateway,9.1.2,203.0.113.10,network-team@example.test,production,vpn-logs,CVE-2024-21887,"mfa,ip_allowlist"
`,
  },
  people: {
    about:
      'One row is one person. The same reference again updates it, and what a person decided about them is kept.',
    required: [
      ['reference', 'your own number for the person, up to 64 characters, with no personal data'],
      ['name', 'up to 255 characters'],
    ],
    optional: [
      ['kind', 'candidate (when left out), contractor or employee'],
      ['claimed_country', 'the country they gave, two letters'],
      ['seen_country', 'the country their network address was in, two letters'],
      ['timezone', 'such as America/New_York'],
      ['uses_vpn', 'true or false; empty when it is not known'],
      ['device_id', 'up to 255 characters'],
      ['phone', 'up to 255 characters'],
      ['payment_account', 'up to 255 characters'],
      ['resume_text', 'up to 100,000 characters'],
    ],
    privacy:
      'Device, phone, payment account and resume text are turned into keyed fingerprints and never stored readable. They only show that two people share one.',
    example: `reference,name,kind,claimed_country,seen_country,timezone,uses_vpn,device_id,phone,payment_account,resume_text
C-1042,Sample Person,candidate,US,US,America/New_York,false,device-7f3a,+1 202 555 0142,ACCT-000111222,"Ten years of backend work"
`,
  },
}
