# Cerberus

A security scanner with three heads, for code and websites you own.

| Head | Command | What it does |
|---|---|---|
| Code | `cerberus scan .` | Finds leaked secrets, injection, unsafe settings, risky CI workflows and AI agent config |
| Site | `cerberus site http://localhost:3000` | Checks headers, cookies, CORS, exposed files and keys in browser scripts |
| AI | `cerberus scan . --ai` | Claude reads the code for logic problems, such as missing ownership checks |

The code and site heads need only Python 3.11 or later: no Docker, no API key, no other packages.

## Install

```bash
git clone https://github.com/AmalJose-01/Cerberus.git
cd Cerberus
python3 -m venv .venv && source .venv/bin/activate
pip install .            # or: pip install '.[ai]' for the AI head
```

## Use

```bash
cerberus scan ~/code/my-app                     # offline
cerberus scan ~/code/my-app --online            # also look up dependencies at osv.dev
cerberus scan ~/code/my-app --history           # also look for secrets in old commits
cerberus scan ~/code/my-app --step              # show one problem at a time
cerberus scan ~/code/my-app --details           # every raw finding
cerberus scan . --format sarif -o cerberus.sarif   # also: json, md

cerberus site http://localhost:3000             # look only
cerberus site http://localhost:3000 --active    # also send harmless test values

cerberus scan . --ai-preview                    # list the files the AI head could read
ant auth login                                  # or set ANTHROPIC_API_KEY
cerberus scan . --ai                            # uses paid Claude API tokens
```

For a site that is not on your computer, prove that you control it. `cerberus proof https://example.com` shows a small
text file to publish there.

## What you get

One table, most urgent first. This example is from a made-up project:

**4 things to fix: 2 fix first, 1 fix soon, 1 when you have time.**

| # | How serious | Problem | Where | Solution |
|---|---|---|---|---|
| 1 | CRITICAL | **SQL query built by joining strings with user input**<br>An attacker could type database commands into your app to read, change or delete data. | `server/app.py:3` | 1. Take the value out of the SQL text.<br>2. Pass values as query parameters instead of putting them in the SQL text.<br>3. Test it by typing a single quote (') in that field. It should not cause an error. |
| 2 | HIGH | **Old package: flask 2.2.0**<br>It has 2 known security problems that attackers can look up. | `server/requirements.txt` | 1. Update to 3.1.3 or newer.<br>2. This is a big version change, so read its upgrade notes and test your app. |
| 3 | MEDIUM | **Third-party action can change without notice**<br>If the action's owner is hacked, the attacker's code runs in your workflow and can read its secrets. | `.github/workflows/deploy.yml:2` | 1. Open the action's page on GitHub and find the version you use.<br>2. Copy its full commit hash (40 characters).<br>3. Replace the version with it: uses: owner/action@HASH |
| 4 | LOW | **Login token kept in localStorage**<br>If a bad script ever gets into your page, it can copy the login token. Probably real, but check it. | `web/login.js:1` | 1. Have the server send the token in a cookie with HttpOnly, Secure and SameSite.<br>2. Remove the localStorage lines.<br>3. Protect forms against requests from other sites (CSRF). |

| How serious | What to do |
|---|---|
| CRITICAL, HIGH | Fix first |
| MEDIUM | Fix soon |
| LOW | Fix when you have time |
| INFO | Good to know, usually nothing to do |

Related findings are grouped, so ten problems in one package are one row. If a command fixes a
problem, it is in the Solution column and listed again below the table, ready to copy. To save the table, add `--format md -o report.md`.

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` could not run, `3` nothing at that
level, but the scan was incomplete. Cerberus never reports an unfinished scan as clean.

To accept a finding, put `cerberus: ignore[rule-name]` in a comment on that line. Reports count suppressed findings.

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
