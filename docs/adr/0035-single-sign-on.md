# ADR 0035: Single sign-on (FND-16)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | OpenID Connect, authorization code with PKCE. No SAML yet | One protocol covers Entra ID, Okta and Google |
| 2 | Off until issuer, client id and secret are set and external calls are allowed | The product makes no outside call by default |
| 3 | The provider sends people back to the web app, which hands the code to the server. State, nonce and verifier wait in a sealed, short-lived cookie | A sign-in that was not started in this browser is refused |
| 4 | Groups give staff roles only, the highest one counts, and no mapped group means no access | A group does not say which organization a customer belongs to |
| 5 | People are found by issuer and subject. An existing account is linked only when the provider says the address is verified, and never one of an enterprise or customer | Whoever can register an address at a provider must not get somebody's account |
| 6 | Losing the group ends access and open sessions at the next sign-in. The last active administrator is never demoted | |
| 7 | TRUSTGRID asks for its own second factor unless the token says that the provider did | |
| 8 | When it is enforced, passwords work only for the listed emergency administrators, and those never use single sign-on | The provider must not be able to lock everybody out |
| 8a | While single sign-on is on, a linked account cannot use its password. While no emergency administrator is listed, administrators keep theirs | Otherwise the old password outlives the group. A provider that is down must not leave nobody able to sign in |
| 8b | A password reset is refused for such an account. Removing the link is an action of its own, with a warning | A reset that removed the link quietly could lock the person out for good |
| 8c | Every session ends after 30 days, one made through the provider after 12 hours, however often it is renewed | A lost group is only noticed at a sign-in |
| 9 | Outside calls: https only, no redirects, short, limited in size, and only to hosts the issuer itself names | A hostile answer must not lead the server into the internal network |

## Known limits

- Tried against a stand-in provider only, never against a real one.
- Enforcing it shuts out enterprise and customer accounts, which have no other way in.
- Replay protection is in memory; after a restart it relies on the provider accepting each code once.
- Google sends no groups (the claim `hd` maps a whole domain); Entra ID leaves them out for people in very many groups, and those are refused.
- After its link is removed, an Entra ID account is not linked again by itself, because Entra ID does not say that the address is verified. While single sign-on is enforced, that person cannot sign in.
- With no emergency administrator listed, one who lost their group at the provider can still sign in with the old password. List at least one.
- A new account is made also when the provider does not say whether the address is verified; the log then has `sso_address_not_vouched_for`.
