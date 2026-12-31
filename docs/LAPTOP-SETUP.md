# Set up TRUSTGRID on a new computer

You need about 1.5 GB of free disk space. The internet is needed for steps 1 to 3 the first time, and never after that.

**What was tested:** these steps, from the .zip to the first page, on one Linux computer with an Intel or AMD processor. It was the development computer, with empty package caches and an unpacked copy, not a new machine. macOS and Windows have **not** been tested. The commands and packages are made for both and should work, but nobody has tried. Two kinds of computer will probably fail in step 3, because one package (`cryptography`) has no ready-made version for them: Macs with an Intel processor, and Windows on ARM.

## 1. Install two programs

| | uv (brings its own Python) | Node.js 22.12 or later |
|---|---|---|
| Linux | `curl -LsSf https://astral.sh/uv/install.sh \| sh` | from <https://nodejs.org/> (the version in your package manager is often too old) |
| macOS | the same command as Linux, or `brew install uv` | from <https://nodejs.org/>, or `brew install node` |
| Windows | `winget install --id=astral-sh.uv -e` | `winget install OpenJS.NodeJS.LTS` |

Then open a **new** terminal window (on Windows: PowerShell) and check that both answer: `uv --version` and `node --version`.

## 2. Unpack

Unpack the .zip into an empty folder inside your own user folder, with a short path. On Windows choose "Extract all"; do not work inside the .zip. Go into the folder it made:

```bash
cd TrustGrid
```

## 3. Set up and start

```bash
uv run scripts/trustgrid.py setup
uv run scripts/trustgrid.py run --demo
```

These lines are the same on every system. The first downloads the packages (about five minutes in our test). The second loads the demo data, which takes about a minute and happens only once, and starts everything. Wait for "TRUSTGRID is ready". Leave the window open; Ctrl-C stops it. Next time only the second line is needed.

## 4. Sign in

Open <http://localhost:5173> and sign in as `admin@demo.test` with the password `Demo-Passw0rd!2026`. The [README](../README.md#sign-in) lists the other accounts. All data is synthetic.

## When something is in the way

| What you see | What to do |
|---|---|
| "Port 5173 ... is in use by another program" | Close that program, or use other ports: `uv run scripts/trustgrid.py run --demo --ui-port 5273 --api-port 8100`, and open <http://localhost:5273> |
| "... in use by TRUSTGRID itself" or "already running" | It runs in another window. Use that one, or press Ctrl-C there first |
| "uv is not installed" or "node is not installed" | Open a new terminal window after installing. If that does not help, install it again |
| "Node.js ... is too old" | Install the current LTS version from <https://nodejs.org/> |
| "The project is not set up yet" | Run the `setup` line of step 3 |
| `setup` fails while downloading | A company network may block it. Try another network, then run `setup` again |
| Windows refuses to run `npm` scripts | Use the lines above as they are; they do not need a change of the execution policy |
| Anything else | Look into `data/logs/api.log` and `data/logs/ui.log` |

## Keep a copy of your data

Everything is in the folder `data`: the database, the accounts and the secret key.

1. Press Ctrl-C and wait until both programs have stopped. A copy made while they run can be incomplete.
2. Copy the whole folder `data` to a safe place. It holds everything you imported and the key, so keep it as private as the original.

To go back to it: stop, rename the present `data` to something else, put the copy in its place under the name `data`, and start again. Use it with the same version of TRUSTGRID or a newer one, never an older one.

## Start again from zero

Press Ctrl-C, **delete the folder `data`** inside TrustGrid, and start again. That removes the database with everything in it, the accounts and the secret key; there is no undo. If you imported anything of your own, it is gone too.

If the installed packages are broken, also delete `backend/.venv` and `frontend/node_modules`, then run `setup` again. To remove TRUSTGRID completely, delete the whole folder.

## Good to know

- The page `/docs` of the API loads its viewer from the internet. Everything else works offline.
- Everything stays on this computer, and only this computer can open the pages. The demo password is public, so do not put the ports on a network.
- On Linux and macOS the files in `data` can be read by you only. Windows uses the rights of the folder it is in, so keep it inside your user folder.
- With `make` (Linux, macOS) the short forms are `make setup`, `make run DEMO=1` and `make help`.
