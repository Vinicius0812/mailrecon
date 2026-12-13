# MailRecon

[Versão em português](README.md)

MailRecon is a program that **helps you check an email address or a username** using only public information. It answers, in plain language:

- Is the email address written correctly?
- Does the domain (the part after `@`, such as `gmail.com`) exist and receive email?
- Does the address appear in known data breaches? *(optional, needs a Have I Been Pwned key)*
- Is there a public page with this username on GitHub, Telegram, Reddit, Gravatar and other sites?

> **Important:** MailRecon shows **leads**, not certainties. A page with the same username may belong to someone else. Use it only with your own data, fictitious data, or with authorization. It never logs in, guesses passwords or uses account recovery.

---

## Try it without sending data

`mailrecon demo --output-dir demo-output` generates fictitious JSON, Markdown and HTML reports without making requests or opening saved investigations. `mailrecon sources` lists available sources without visiting them. Add `--html-out report.html` to save an interactive report; this flag does not change what requests the command makes. HTML masks email addresses by default.

## 1. Installation (Windows)

You only do this **once**.

1. **Install Python:** go to <https://www.python.org/downloads/>, download Python 3.11 or newer, and **tick "Add python.exe to PATH"** on the first installer screen.
2. **Download MailRecon:** click the green **Code** button on this GitHub page, then **Download ZIP**, and extract it (for example into `Documents\mailrecon`). Git users can run `git clone https://github.com/Vinicius0812/mailrecon.git`.
3. **Open a terminal in the folder:** open the `mailrecon` folder in File Explorer, click the address bar, type `powershell` and press **Enter**.
4. **Install:** paste these commands one at a time, pressing **Enter** after each:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

5. **Start it:**

```powershell
.\.venv\Scripts\mailrecon.exe --language en
```

Next time, just repeat steps 3 and 5.

## 2. Installation (Linux / macOS)

```bash
git clone https://github.com/Vinicius0812/mailrecon.git
cd mailrecon
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
mailrecon --language en
```

## 3. First use: the guided menu

Typing only `mailrecon --language en` opens a menu:

```text
  [1] Check one email address (format, domain and known leaks)
  [2] Guided investigation (name, email, username...) step by step
  [3] Repeat the last investigation
  [4] Show all commands and options (advanced)
  [0] Exit
```

Pick a number and press Enter. You do not need to memorize any command. The default interface language is Brazilian Portuguese; `--language en` must come **before** the command.

## 4. Command examples

On Windows without activating the environment, replace `mailrecon` with `.\.venv\Scripts\mailrecon.exe`.

```bash
mailrecon --language en analyze person@example.com --no-hibp
mailrecon --language en analyze person@example.com --no-hibp --md-out reports/analysis.md
mailrecon --language en investigate --username person --check-public-profiles --no-hibp
mailrecon --language en investigate --name "Example Person" --email person@example.com --domain example.com --no-hibp --md-out reports/investigation.md --json-out reports/investigation.json
mailrecon --language en interactive --no-hibp
mailrecon --language en rerun-last
mailrecon --language en --help
mailrecon --language en analyze person@example.com --no-hibp --md-out reports/analysis-pt.md --markdown-language pt-br
```

```powershell
.\.venv\Scripts\mailrecon.exe --language en analyze person@example.com --no-hibp
```

`@example.com` addresses are fictitious test data.

## 5. Reading the result

Every result starts with **"Results at a glance"** and **"What to do next"**, written for non-technical readers, followed by technical details.

| You see | Meaning |
| --- | --- |
| **a public page answered for this name** | The site has a page with this username. **Check whether it is the same person.** |
| **profile not found** | The site says nobody uses this name. |
| **not checked automatically (login wall)** | Instagram, Facebook, LinkedIn, X and TikTok hide profiles behind login. Open the link yourself. |
| **the check was blocked** | The site refused the request. No conclusion; try later. |
| **inconclusive result** | The site's answer does not tell whether the profile exists. |
| **username not allowed on platform** | The site does not accept that format, so it was not queried. |

The **review priority (0-100)** only helps decide what to look at first. It is **not** a probability that the person was identified.

## 6. Checked sites and accuracy

Following the approach of [Mr. Holmes](https://github.com/Lucksi/Mr.Holmes), each site has its **own detection rule**, because an HTTP status alone produces many false positives:

- **Status code** (GitHub, Codeberg, DEV, Docker Hub, Keybase, Lichess, Bluesky, Gravatar).
- **Not-found message on the page or public API** (GitLab, Telegram, Reddit, Chess.com, Duolingo).
- **Manual link only** (LinkedIn, Instagram, Facebook, X, TikTok).

Extra safeguards: a **control probe** with a random, non-existent username downgrades sites that answer "found" for everything; **per-site username formats** skip impossible names; a **Gravatar lookup by email hash** gives a signal tied to the email itself without sending the address; requests use **browser-like headers**. Rules live in `src/mailrecon/core/site_catalog.py`.

## 7. Breach lookup (HIBP)

Breach checks use [Have I Been Pwned](https://haveibeenpwned.com/API/Key), which requires a **paid key**. Without it, everything else works. To enable it, copy `.env.example` to `.env` and set `HIBP_API_KEY=your_key`. Use `--no-hibp` to skip it per command.

## 8. Troubleshooting

| Problem | Fix |
| --- | --- |
| `py`/`python` not recognized | Reinstall Python with **"Add python.exe to PATH"** ticked, then reopen PowerShell. |
| `mailrecon` not recognized | Use `.\.venv\Scripts\mailrecon.exe` on Windows, or `source .venv/bin/activate` first on Linux/macOS. |
| "running scripts is disabled" | No activation needed: call `.\.venv\Scripts\mailrecon.exe` directly. |
| Many "blocked" profiles | The site rate-limited you. Wait a few minutes. |

## 9. Privacy

Use only with your own, fictitious or explicitly authorized data. Screen output and Markdown reports mask emails (`--reveal-emails` shows them). **JSON reports and `.mailrecon-temp/` keep full data**: never publish them for real people.

## 10. For developers

```bash
python -m pip install -e '.[dev]'
ruff check src tests
python -m pytest -q --cov
```

The CLI also runs as `python -m mailrecon`. CI runs lint and tests (85% minimum coverage) on Linux and Windows with Python 3.11-3.14. Lab-only commands:

```bash
mailrecon --language en lab-admin --handle fictional_user --scenario found --md-out reports/lab.md
mailrecon --language en lab-smtp-validate person@lab.local --lab-domain lab.local --transport mock --no-network --check vrfy
```

Architecture, confidence rules, refinement and configuration variables are documented in the [Portuguese README](README.md#10-para-desenvolvedores).
