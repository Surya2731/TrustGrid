"""Actions on real systems: Microsoft Entra ID, Okta and AWS IAM (RSP-10). Off by default.

Tested against stand-ins of these systems only, never against a real tenant. The product says so
too, wherever a person decides (switches.py).

Three switches, and each one alone stops everything: TRUSTGRID_ENABLE_LIVE_ACTIONS,
TRUSTGRID_ALLOW_EXTERNAL_CALLS and the connection itself. They are looked at before every request.
A live run is never automatic. It needs a dry run on the same real systems first, and a person who
approves it. Protected accounts are left alone whatever anybody approves.

    http.py      one request, with nothing clever, and the rules every request must pass
    sigv4.py     how AWS wants its requests signed
    systems.py   what the three have in common; entra.py, okta.py and aws.py are the three
    side.py      the switches, the stored connections, and opening a line to one
    look.py      what a playbook would act on in the real systems: the plan
    steps.py     doing one step and undoing it
    connections.py   adding, checking and removing connections
"""
