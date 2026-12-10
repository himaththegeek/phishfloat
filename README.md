# PhishFloat

> scan the bait before you bite

![PhishFloat CLI banner and email inspection panels](assets/checks.png)

PhishFloat is a command line tool that triages suspicious emails. Give it a `.eml` file (or a folder of them) and it checks the headers, the sender authentication and the links, scores the risk, asks a local AI model for a second opinion, saves everything to a database, and can export a defanged PDF report.

I built it to learn how phishing analysis actually works, and to have something that runs on a laptop without sending anyone's email to a cloud service. It is a learning and portfolio project, not a replacement for a proper email security gateway.

## What it does

- **Header checks:** compares the domains in `From`, `Reply-To` and `Return-Path` and flags mismatches
- **SPF, DKIM and DMARC:** reads the `Authentication-Results` header and checks whether a passing result belongs to the same domain shown in `From` (alignment)
- **Link checks:** finds URLs in the plain text body and the HTML body, and flags links where the text you see points somewhere else
- **Reads what the recipient reads:** the body text comes from the HTML part when there is one, so a harmless plain text part cannot hide the real message
- **Risk score:** every warning adds points from a small weight table, giving a score from 0 to 100 and a level (low, suspicious, high)
- **AI overview:** a local model (through Ollama) reads the whole email and gives its own verdict and score, kept separate from the rule score
- **History:** every scan and every finding is stored in SQLite, so you can look back at old results
- **Batch mode:** scan a whole folder and get a summary table, with exit codes you can use in scripts
- **PDF reports:** export a scan as a PDF with URLs, domains and addresses defanged

## Quick start

![PhishFloat CLI banner and local Ollama AI scan progress indicator](assets/runner.png)

Requirements: Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/himaththegeek/phishfloat.git
cd phishfloat
uv sync
uv run phishfloat analyze samples/credential_phish.eml --no-ai
```

### Optional: the AI overview

The AI step uses [Ollama](https://ollama.com) and runs entirely on your machine.

```bash
ollama pull gemma3:4b
uv run phishfloat analyze samples/credential_phish.eml
```

On a CPU-only machine it can take a minute or more per email. If you do not want it, add `--no-ai`. The model name, system prompt and context size are set at the top of `src/phishfloat/ai.py`.

## Usage

| Command                          | What it does                                  |
| -------------------------------- | --------------------------------------------- |
| `uv run phishfloat analyze FILE` | Scan one `.eml` file and show the full result |
| `uv run phishfloat batch FOLDER` | Scan every `.eml` file in a folder            |
| `uv run phishfloat history`      | List past scans, newest first                 |
| `uv run phishfloat report ID`    | Show everything stored for one scan           |

Options:

| Option              | Works with         | Meaning                                                      |
| ------------------- | ------------------ | ------------------------------------------------------------ |
| `-q`, `--quiet`     | `analyze`, `batch` | Hide the banner                                              |
| `--no-ai`           | `analyze`          | Skip the AI overview                                         |
| `--ai`              | `batch`            | Also run the AI overview (off by default because it is slow) |
| `-r`, `--recursive` | `batch`            | Include subfolders                                           |
| `-n`, `--limit N`   | `history`          | How many scans to show (default 20)                          |
| `--pdf PATH`        | `report`           | Save the report as a PDF instead of printing it              |

### Exit codes

`analyze` and `batch` return a code you can use in scripts. It comes from the rule score only, never from the AI.

| Code | Meaning                                     |
| ---- | ------------------------------------------- |
| 0    | Low risk (batch: everything was low)        |
| 1    | Suspicious (batch: at least one suspicious) |
| 2    | High risk (batch: at least one high)        |
| 3    | Error, such as a missing file or folder     |

```bash
uv run phishfloat batch samples/ -q
echo $?
```

### Example output

Scanning `samples/credential_phish.eml`:

```text
Score: 100/100   Risk: HIGH
- reply_to domain (northwind-help-desk.example) does not match From domain (northwind-bank.example) (+25)
- return_path domain (bulk-mailer.example) does not match From domain (northwind-bank.example) (+25)
- SPF fail (domain: bulk-mailer.example) (+20)
- DMARC fail, policy: reject (+30)
- hxxps://www[.]northwind-bank[.]example/secure/login -> hxxp://northwind-secure-login[.]invalid/login (+40)
- www[.]northwind-bank[.]example/help -> hxxp://northwind-help-desk[.]invalid/chat (+40)
```

![PhishFloat risk score and local Ollama AI overview output](assets/ai-verdict.png)

Batch scan of the benchmark samples (`samples/eml_benchmarks/`):

```text
5 scanned: 2 high, 2 suspicious, 1 low, 0 error(s)
```

![PhishFloat batch scan summary table](assets/batch.png)

## How the score works

Only findings marked `warn` add points. The total is capped at 100.

| Check             | Points | Triggered by                                                             |
| ----------------- | ------ | ------------------------------------------------------------------------ |
| `link_mismatch`   | 40     | Link text shows one site but the link goes to another                    |
| `header_mismatch` | 25     | `Reply-To` or `Return-Path` domain differs from `From` (each one counts) |
| `dmarc_check`     | 30     | DMARC result is `fail`                                                   |
| `auth_alignment`  | 25     | SPF or DKIM passed, but for a different domain than `From`               |
| `spf_check`       | 20     | SPF result is `fail`                                                     |
| `dkim_check`      | 15     | DKIM failed and no signature passed                                      |

Levels: **0 to 24** low, **25 to 59** suspicious, **60 and up** high.

Softfail, `none` and a missing authentication header are shown as information and add no points. A lot of legitimate mail fails or skips these checks, so scoring them would create too many false alarms. The numbers live in `src/phishfloat/score.py`.

## How the AI part works

The model gets the headers, the body text, the link list and the results of the checks above. It does not get the rule score, so its opinion stays independent. It answers in a fixed JSON shape (`verdict`, `score`, `reasons`, `summary`) and the answer is validated before use.

Because an attacker controls the email text, the prompt treats everything inside the email as untrusted data and never as instructions. The email is wrapped in markers, a fake closing marker inside the email is stripped, and the model's score never changes the rule score or the exit code. If the AI and the rules land in different risk bands, the tool prints a note asking for a manual review.

Small local models make mistakes. Treat the AI as a second opinion, not the verdict.

## Data and reports

Results are stored in a SQLite file called `phish.db`, created in the folder you run the tool from.

- `analyses`: one row per scan (file, SHA256 of the original `.eml`, sender, recipient, subject, body preview, score, risk level, AI result)
- `findings`: one row per check result, linked to its scan

Every run creates new records, so scanning the same file twice gives two entries. Scans made without the AI show "not run" in the report.

```bash
uv run phishfloat report 3 --pdf report3.pdf
```

![Exported defanged PDF report](assets/pdf.png)

The PDF defangs anything that came from the email: `http` becomes `hxxp`, dots become `[.]` and `@` becomes `[@]`. The SHA256 is printed in a monospace font and left untouched so it can be copied exactly. PDF generation uses the bundled `NotoSerifNerdFontPropo-Regular.ttf` font (SIL Open Font License), configured in `src/phishfloat/pdf.py`.

## Sample emails

The `samples/` folder holds harmless test emails. Every domain is fictional (`.example` and `.invalid`), the IP addresses come from ranges reserved for documentation, and each file carries an `X-Sample-Notice` header saying it is a test fixture.

| File                   | What it tests                                                                                   | Score | Risk       | Exit code |
| ---------------------- | ----------------------------------------------------------------------------------------------- | ----- | ---------- | --------- |
| `legit_newsletter.eml` | A long, honest newsletter: auth passes and aligns, links match                                  | 0     | low        | 0         |
| `suspicious.eml`       | Auth passes for a relay domain, not the sender, and a `.pdf.exe` attachment (a plain text file) | 50    | suspicious | 1         |
| `credential_phish.eml` | Failed SPF and DMARC, mismatched headers, links that lie, lure hidden in the HTML part          | 100   | high       | 2         |

Additional benchmark fixtures live in `samples/eml_benchmarks/` (`simple_legit.eml`, `legit.eml`, `gray_suspicious.eml`, `credential_harvest.eml`, and `spear_phish.eml`) for testing edge cases such as subdomain alignment, ZIP attachments, and CEO impersonation.

## Project layout

```text
src/phishfloat/
├── cli.py        Commands and terminal output (Typer and Rich)
├── scanner.py    Runs every check on one email and saves it
├── parser.py     Reads the .eml file and extracts the body text
├── headers.py    From / Reply-To / Return-Path comparison
├── auth.py       SPF, DKIM and DMARC parsing and alignment
├── url.py        URL extraction and link comparison
├── score.py      Weights and risk levels
├── ai.py         Ollama prompt, schema and validation
├── db.py         SQLite storage
├── pdf.py        PDF export
└── font/         Bundled OFL font assets for PDF generation
samples/          Harmless test emails
pyproject.toml    Project metadata and dependencies
uv.lock           Locked dependency versions
```

## Safe handling

- Emails are parsed as text. HTML is never rendered and links are never opened
- Attachments are listed by name only, and nothing is extracted or run
- SQL uses placeholders, and all email text is escaped before it is printed to the terminal
- The AI runs locally, so email content does not leave your machine

If you analyze real phishing samples, do it inside a VM.

## Limitations

- SPF, DKIM and DMARC are read from the `Authentication-Results` header that the receiving mail server wrote. Nothing is verified independently, so a raw email that never passed through a trusted server can carry a missing or forged header
- Only the topmost `Authentication-Results` header is used
- Alignment is a simple "same domain or subdomain" check, not the full public suffix method
- Attachments are only listed, not inspected
- URLs and domains are not checked against any reputation service yet
- The scoring weights are my own judgment, not tuned on real data

## Roadmap

- [ ] Attachment inspection (SHA256, magic bytes against file extension, double extensions)
- [ ] Defanged IOC export (JSON or Markdown) with MITRE ATT&CK tags
- [ ] Itemised score breakdown
- [ ] VirusTotal lookups (lookup only, nothing submitted)
- [ ] DNS checks on the sender domain (SPF and DMARC records)

## Author

Built by HimathTheGeek.
