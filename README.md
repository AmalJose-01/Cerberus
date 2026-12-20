# Cerberus

Cerberus checks your own code and websites for security problems. It shows them in one table, most urgent first, with
simple steps to fix each one, and saves the table as a PDF in your Downloads folder.

**New here? Follow steps 1 to 4.** They take a few minutes and need no account or API key.

## Step 1: Check that you have Python and Git

Open a terminal (on a Mac: press Cmd+Space, type `Terminal`, press Enter) and run:

```bash
python3 --version
git --version
```

You need Python **3.11 or newer**. If it is missing or older, get it from [python.org](https://www.python.org/downloads/).
These instructions are for Mac and Linux.

## Step 2: Install Cerberus (only once)

Run these lines one at a time:

```bash
git clone https://github.com/AmalJose-01/Cerberus.git
cd Cerberus
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

Check that it works:

```bash
cerberus --version
```

It should show a version number, such as `0.1.0`.

## Step 3: Scan your project

Type this with a space at the end, but do not press Enter yet:

```
cerberus scan --online 
```

Drag your project's folder from Finder into the terminal. Its path fills in by itself. Now press Enter. For example:

```bash
cerberus scan --online ~/Documents/my-app
```

`--online` checks your packages for known security problems. It sends only their names and versions to
[osv.dev](https://osv.dev), never your code. Cerberus does not change anything in your project.

## Step 4: Read the results and fix them

You get a table like this one, from a made-up project:

**4 things to fix: 2 fix first, 1 fix soon, 1 when you have time.**

| # | How serious | Problem | Where | Solution |
|---|---|---|---|---|
| 1 | CRITICAL | **SQL query built by joining strings with user input**<br>An attacker could type database commands into your app to read, change or delete data. | `server/app.py:3` | 1. Take the value out of the SQL text.<br>2. Pass values as query parameters instead of putting them in the SQL text.<br>3. Test it by typing a single quote (') in that field. It should not cause an error. |
| 2 | HIGH | **Old package: flask 2.2.0**<br>It has 2 known security problems that attackers can look up. | `server/requirements.txt` | 1. Update to 3.1.3 or newer.<br>2. This is a big version change, so read its upgrade notes and test your app. |
| 3 | MEDIUM | **Third-party action can change without notice**<br>If the action's owner is hacked, the attacker's code runs in your workflow and can read its secrets. | `.github/workflows/deploy.yml:2` | 1. Open the action's page on GitHub and find the version you use.<br>2. Copy its full commit hash (40 characters).<br>3. Replace the version with it: uses: owner/action@HASH |
| 4 | LOW | **Login token kept in localStorage**<br>If a bad script ever gets into your page, it can copy the login token. Probably real, but check it. | `web/login.js:1` | 1. Have the server send the token in a cookie with HttpOnly, Secure and SameSite.<br>2. Remove the localStorage lines.<br>3. Protect forms against requests from other sites (CSRF). |

1. Start at row 1 and work down. Follow the steps in the **Solution** column.
2. If there is a command to run, it is listed again under the table, ready to copy. Run it from your project's folder.
3. Test your app, then scan again. Fixed problems disappear from the table.

| How serious | What to do |
|---|---|
| CRITICAL, HIGH | Fix first |
| MEDIUM | Fix soon |
| LOW | Fix when you have time |
| INFO | Good to know, usually nothing to do |

**Where is the PDF?** In your Downloads folder, with a name like `cerberus-my-app-2026-12-20-1430.pdf`. It lists your weak
spots, so do not share it publicly or commit it.

**Found a real password or key?** Replace it where you got it. Deleting it from the code is not enough.

## Using it again later

Each new terminal window needs these two lines first:

```bash
cd path/to/Cerberus
source .venv/bin/activate
```

To get the newest version, also run `git pull` and then `pip install .`

## If something goes wrong

| You see | What to do |
|---|---|
| `command not found: cerberus` | Run `source .venv/bin/activate` in the Cerberus folder. |
| `command not found: python3` | Install Python (step 1). |
| `requires a different Python` | Your Python is older than 3.11. Install a newer one, delete the `.venv` folder and repeat step 2. |
| `does not exist` | Check the folder path. If it has spaces, put it in quotes. |
| `INCOMPLETE` | Something could not be checked. The reason is written next to it. |
| `The PDF could not be saved` | Allow your terminal to use the Downloads folder in your computer's privacy settings. |
| A problem that is not real | Add a comment with `cerberus: ignore[rule-name]` on that line. `--details` shows the rule name. |

## More things it can do

**See one problem at a time**

```bash
cerberus scan --online --step ~/Documents/my-app
```

**Look for passwords in old git commits**

```bash
cerberus scan --online --history ~/Documents/my-app
```

**Check a running website.** Start your app, then use its address. `--active` also sends harmless test values, so use a
test copy of your site.

```bash
cerberus site http://localhost:3000 --active
```

For a site on the internet, you must first prove that it is yours. This command shows a small text file to put on it:

```bash
cerberus proof https://example.com
```

**Ask Claude to review the code.** This finds logic problems, such as one user being able to see another user's data. It
sends your source code to the Claude API, with recognised secrets removed, and **it costs money**.

```bash
pip install '.[ai]'
ant auth login                                   # or set ANTHROPIC_API_KEY
cerberus scan --ai-preview ~/Documents/my-app    # shows which files it could send
cerberus scan --ai ~/Documents/my-app
```

**All options**

| Option | What it does |
|---|---|
| `--online` | Checks packages for known problems |
| `--history` | Looks for secrets in old commits |
| `--step` | Shows one problem at a time |
| `--details` | Shows every single finding instead of the table |
| `--exclude "docs/*"` | Skips matching files; can be used more than once |
| `--no-pdf` | Does not save the PDF |
| `--pdf` | Saves the PDF even when run from a script |
| `--format md -o report.md` | Saves the table as a file; also `json` and `sarif` |
| `--fail-on medium` | Sets when the exit code is 1 (default `high`) |

Exit codes, for scripts: `0` clean, `1` problems at or above `--fail-on`, `2` could not run, `3` nothing that serious, but
the scan was incomplete.

## Guardrails

A security agent reads hostile input and holds powerful access, so these limits are in code, not in a prompt.

- **Scope.** Requests go only to the exact scheme, host and port you name. Redirects elsewhere are not followed. Cloud
  metadata addresses are always refused, and the checked IP address is the one used.
- **Ownership.** Any site that is not on your computer must serve a proof file first.
- **No changes.** Only GET, HEAD and OPTIONS are sent, with a speed limit and a request limit. Links that look like
  logout or delete are skipped. A badly built site can still change data on a GET, so test a staging copy first.
- **The AI can only read.** It has four tools: list, read, search and report. It has no shell, network or write access,
  so text planted in a project cannot make it act. Planted text could still mislead its review.
- **Secrets stay here.** Recognised secrets are removed from reports and before code goes to the API. Files such as
  `.env` and private keys are never sent. A secret in an unusual format could be missed.
- **Quotes are checked.** An AI finding is rejected unless the code it quotes is at that place in the file.
- **Scanned projects are not trusted.** Cerberus never runs their code, follows their symlinks, loads their settings, or
  lets their git config start programs.
- **Audit log.** Each run writes a log to `~/.cerberus/audit`. `cerberus audit FILE` shows whether it was changed.

## Compared with Strix

[Strix](https://github.com/usestrix/strix) inspired this project. No Strix code is used. They do different jobs:

| | Strix | Cerberus |
|---|---|---|
| Approach | AI agents that attack the app and prove exploits | Fixed checks, plus an optional AI reviewer that only reads |
| Attack depth | **Much deeper**: browser, proxy, sqlmap, nuclei and more | Basic probes only |
| Needs | Docker and a model API key | Python |
| Scope | Set by the user; the agent's prompt calls it "not a ceiling" | Enforced in code, with proof of ownership |
| Agent access | Shell with sudo inside a container | Four read-only tools |
| Same result each run | No | Yes, without `--ai` |

Based on Strix commit `352d8da` (December 2026). Cerberus is the safer tool to run often; Strix finds more when you need
a real penetration test. Use both.

## Limits

- Python is analysed by following data inside each function. Other languages use line patterns, which miss more.
- The site head does not log in, so pages behind a login are not checked.
- A clean result does not mean that a project is secure.

## Run in GitHub Actions

This shows the table on the workflow run's page. Pin the commit you have reviewed:

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v4
  - run: pip install git+https://github.com/AmalJose-01/Cerberus.git@COMMIT_HASH
  - run: cerberus scan . --online --format md >> "$GITHUB_STEP_SUMMARY"
```

If your repository has GitHub code scanning, `--format sarif -o cerberus.sarif` writes a file you can send to it with
`github/codeql-action/upload-sarif`.

## Develop

```bash
pip install -e '.[ai,dev]'
ruff check . && pytest
```

Scan only what you own or have written permission to test. MIT licensed.
