# ADR 0032: Exposure, and the privacy of people-risk (TRM-09, TRM-11, TRM-12, IDN-13)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Device, phone, payment and resume values are never stored. A keyed fingerprint per organization is, and only to find two people who share one | The product needs to compare them, not to know them |
| 2 | Fingerprints never leave the server, not even to an administrator | |
| 3 | Seeing people-risk needs its own permission. Customers and viewers do not have it | It is about named people |
| 4 | The words are "look at first", with the reasons, never a verdict. A review needs a note, and shows who decided | A shared device can be a family |
| 5 | Deleting people also deletes the events about them, the alerts that quote them and the second-channel checks in their name | An alert held the reference and the fingerprint |
| 6 | A country that does not match is medium without a VPN and low when that is unknown. A time zone that does not match is low | |
| 7 | Look-alike package names are compared offline with bundled lists of popular names | No outside call |
| 8 | Remote-access tools are recognised by a catalogue. Approving one puts it on the list the rules use | One decision, both places |
| 9 | Phone numbers match only when their countries are the same, taken from the number or from the claimed country. Without either, only the digits as given are compared | The last digits alone made strangers look like one person |
| 10 | Roles without `people.read` still see that an alert about registered people exists, but not whom, wherever it appears: alerts, incidents, runs, reports, downloads and the timeline (`incidents/privacy.py`) | Totals must agree between roles; names need not |
| 11 | A large import is written in parts with pauses, so that others can work. If it breaks off, the finished parts stay, and sending the file again completes it | One import held the database for minutes |

## Known limits

- Look-alikes with one letter of difference only. Among less popular real names about 1.1% (PyPI) and 0.4% (npm) are flagged wrongly.
- A renamed tool is not recognised. The answer says when only the file name matched.
- Changing `TRUSTGRID_JWT_SECRET` means old and new fingerprints no longer match.
- Deleting 50,000 people holds the database for about 6.5 seconds on a busy machine, and a sign-in at that moment can fail. It is one step on purpose: a deletion must not be left half done.
- Resumes match only when the wording is the same.
