# redactator

Reversible, **local** redaction of sensitive data in terminal output, logs and
files, so you can safely paste client material into a cloud LLM and then map the
model's reply back to the real values.

It replaces each sensitive value with a **format-preserving placeholder** (an IP
becomes an IP, a domain becomes a domain, a hash becomes a same-length hash),
keeps the mapping **consistent** (the same value always gets the same
placeholder) and **reversible** (stored in a local vault), and leaves everything
else - including ANSI colour codes - byte-for-byte intact.

```
redactor --redact   input.log        output.log      # hide secrets
#   -> share output.log with a cloud LLM, get back llmresult.json / .md / ...
redactor --unredact llmresult.json   restored.json   # put the real values back
```

Standard library only - no third-party dependencies.

## Why

Cloud models reason better than most local ones, but client logs are full of
identifying data you cannot send off-site: hostnames, usernames, client names,
internal domains, IPs, passwords and hashes. `redactator` strips that out
locally, preserving enough structure that the model can still reason about the
text ("same host here and here", "this is an internal vs external IP"), then
restores the model's answer for you.

## Install

```bash
pip install -e .
```

This provides two identical console commands: `redactor` and `redactator`.
You can also run it without installing: `python3 -m redactator ...` (with the
`src/` directory on `PYTHONPATH`).

## Quick start

```bash
# Redact, using a config of known client names/hosts, and print a summary
redactor --redact engagement.log safe.log --config engagement.json --stats

# ... paste safe.log into your cloud LLM, save its reply as reply.md ...

# Restore the real values in the reply
redactor --unredact reply.md reply.restored.md
```

`-` works for stdin/stdout:

```bash
cat app.log | redactor --redact - - > safe.log
```

## What it detects

High-confidence detectors (always on, toggle off with `--disable`):

| Category | Examples |
| --- | --- |
| `ipv4`, `ipv6` (+ CIDR) | `10.10.5.23`, `2001:db8::1`, `10.0.0.0/16` |
| `domain` | `dc01.acme-corp.com`, `fs02.acme.local` (host labels redacted, generic ones kept; internal suffixes such as `.local`, `.corp`, `.lan`, `.internal` recognised) |
| `email` | `jane.doe@acme-corp.com` (split into user + domain) |
| `mac` | `00:0C:29:AB:CD:EF` |
| `username`, `netbios` | `ACME\jsmith`, `user=jsmith`, `"user":"jsmith"` |
| `hostname` | `\\FILESRV02\share`, `hostname: DC01`, FQDN host labels |
| `password` | `password=...`, `pwd:...`, `"password":"..."` |
| `hash` | NTLM, `LM:NT` pairs, secretsdump lines, `/etc/shadow`, bcrypt, `$6$...` |
| `token`, `awskey`, `jwt` | `api_key=...`, `AKIA...`, `eyJ...` |
| `privkey` | PEM `BEGIN ... PRIVATE KEY` blocks |
| `sid`, `uuid`, `ccard` | `S-1-5-21-...`, GUIDs, Luhn-valid card numbers |
| `phone` | `312-555-0142`, `646.555.0177`, `(312) 555-0142`, `+44 20 7946 0958` |

Plus any exact **client names, people, hostnames, usernames, domains or extra
terms** you list in a config file - the most reliable signal, because you know
them. Config terms match case-insensitively and also inside `_`/`-`-joined
words (`Globex` catches `globex_prod`).

Whole private blocks and special addresses (`10.0.0.0/8`, `192.168.0.0/16`,
`0.0.0.0`, `127.0.0.1`, ...) identify nobody and are left as-is.

**Naming patterns.** Exact terms miss hosts you have not seen yet. A config
`patterns` map adds regexes per category, matched like config terms
(case-insensitive, not glued to a letter or digit):

```json
"patterns": {"hostname": ["MVX[A-Za-z0-9-]{2,}"]}
```

`MVXDC01`, `MVXSQL07` and `mvxfs02` then all become host placeholders.
`--suggest-config` proposes such a pattern when two or more hostnames share an
org/site prefix, after stripping role codes (`MVXDC01` + `MVXDC02` -> `MVX`).
Generic prefixes (`DESKTOP-`, `SRV`, `WIN`) are never proposed. An `allow`
entry still wins over a pattern.

**Public reference sites stay readable.** Domains of vendor advisories,
standards bodies and CVE databases (`wordpress.org`, `learn.microsoft.com`,
`nvd.nist.gov`, `github.com`, ...) are not client data, so they are kept and
links in a report still work. Multi-tenant hosting domains whose subdomains
name the client (`*.onmicrosoft.com`, `*.sharepoint.com`, `*.windows.net`,
`*.amazonaws.com`, `*.okta.com`) are never on that list. A domain you list
under `domains` is always redacted; `"keep_public_domains": false` turns the
list off.

**Default accounts are never redacted.** Built-in account names are universal,
not client-identifying, so they are kept while the hashes and other secrets on
the same line are still redacted: Windows/AD (`Administrator`, `Guest`,
`krbtgt`, `DefaultAccount`, `SYSTEM`, ...), Unix/Linux (`root`, `daemon`,
`www-data`, `postgres`, `sshd`, ...) and macOS service accounts (any
underscore-prefixed name such as `_spotlight` or `_mdnsresponder`). To
force-redact one anyway, list it under `usernames` in your config - explicit
config terms override the exemption.

**Well-known hashes are kept too.** The blank LM hash, the NT hash of an empty
password, and the empty-string MD5/SHA digests are universal constants, not
secrets, so they are left intact - while real hashes on the same line are still
redacted. This keeps useful signal (such as "this account has no password set")
visible without leaking anything.

### When in doubt: the local LLM

Genuinely ambiguous tokens (a bare 64-char hex that might be a password hash or
just a checksum; an upper-case token like `EXCH2019` that might be a host) are
sent to a **local** OpenWebUI model (`gpt-oss:20b` by default) which decides
whether they are sensitive. Decisions are cached in the vault for speed and
consistency. If the model is unreachable, redaction continues on regex + config
signal alone and prints a note - it never fails or blocks.

Defaults: `http://localhost:3000` (OpenAI-compatible `/api/chat/completions`),
model `gpt-oss:20b`. Override via config, flags, or environment:

```bash
export OPENWEBUI_URL=http://localhost:3000
export OPENWEBUI_API_KEY=sk-...        # if your instance needs a key
export REDACTATOR_LLM_MODEL=gpt-oss:20b
redactor --redact in.log out.log --llm-aggressive   # send more candidates
redactor --redact in.log out.log --no-llm           # disable entirely
redactor --check-llm                                # test URL, API key and model
```

Reasoning models (gpt-oss, Qwen 3.x) think before answering, which mostly
costs time on these short extraction tasks. Requests ask for low reasoning by
default (`"reasoning_effort"`, plus gpt-oss's `Reasoning: low` system line);
change it with `--llm-reasoning low|medium|high|none` or `"llm": {"reasoning": ...}`.
`--suggest-config` prints how long it took, which makes comparing models easy:

```bash
redactor --suggest-config roe.md --config /tmp/try.json --yes --llm-model gpt-oss:20b
redactor --suggest-config roe.md --config /tmp/try2.json --yes --llm-model gemma4:12b --llm-reasoning none
```

`--check-llm` sends one tiny request and reports what is wrong when it fails:
a missing/invalid API key (HTTP 401), nothing listening (server or SSH tunnel
down), the server closing the connection, or a timeout. Requests time out
after 30 s (180 s for `--suggest-config`, which sends text chunks); raise it
with `--timeout` for a slow model.

**Chunking.** `--suggest-config` sends the text in chunks of about 4000
characters (`--llm-chunk CHARS`, `"llm": {"chunk_chars": ...}`). Chunks end
at a paragraph break where one is near, and each repeats the last ~300
characters of the one before so a name on the seam keeps its context. The
whole input is scanned unless you cap it with `--llm-max-chunks N`. A chunk
that times out is split in half and retried, and later chunks start at the
size that worked, so one slow chunk costs one timeout. Each request is shown
as it finishes:

```
  llm chunk 1/9  3.8 KB  41.2s  timeout, splitting
  llm chunk 2/10  1.9 KB  12.0s  14 term(s)
```

Smaller chunks suit small models: they answer faster and miss less in a
short text. `--redact` asks about uncertain tokens in batches of 25
(`"llm": {"batch_size": ...}`), up to 200 per run (`"max_candidates"`); it
says so when tokens over the cap were not asked about.

**Local models only.** Before sending any text, redactator asks Open WebUI's
`/api/models` where the configured model is served from (or, for a plain
Ollama URL, checks `/api/tags`). It only proceeds for a model on a local Ollama
connection (or a connection the admin marked local). Cloud connections such as
the Gemini API (`models/...` ids), Ollama `:cloud` models and pipes are
refused, and so is any model it cannot confirm - nothing is sent. Override
with `--llm-allow-remote` / `"llm": {"allow_remote": true}` only if you mean
it. `--check-llm` shows the verdict.

The tool warns when the LLM URL is plain `http://` to another machine: the
text and the API key would cross the network unencrypted. Use HTTPS or tunnel
the server to localhost:

```bash
ssh -fNL 3000:127.0.0.1:3000 llm-host
redactor --check-llm --llm-url http://localhost:3000
```

## Placeholders

Placeholders look like the original so the text stays readable and the LLM keeps
its bearings, but come from reserved/documentation ranges so they are obviously
synthetic:

| Original | Placeholder |
| --- | --- |
| `10.10.5.23` (internal) | `10.200.0.1` (internal-looking) |
| `8.8.8.8` (external) | `198.18.0.1` (external-looking, reserved) |
| `fc00::1` (ULA / internal) | `fd00::1` |
| `2606:4700::1` (global) | `2001:db8::1` |
| `10.0.0.0/24` (CIDR) | `10.200.0.0/24` (prefix kept) |
| `acme-corp.com` | `domain1.example` |
| `dc01.acme-corp.com` | `host01.domain1.example` |
| `fs02.acme.local` | `host02.domain2.local` (internal suffix kept) |
| `Globex` / `Globex Industries` (config) | `Client1` / `Client1 Industries` |
| `Jane Doe` (config `people`) | `Person1` |
| `312-555-0142` | `555-555-0100` (fictional range, same layout) |
| `jsmith` | `user1` |
| `00:0C:29:AB:CD:EF` | `02:...` (locally-administered) |
| `8846f7eaee8fb117...` (NTLM) | same-length random hex |

Same input + same vault always produce the same placeholders.

**Spelling variants stay one entity.** Names, domains and hosts are matched
case-insensitively and the placeholder copies the case pattern of each
spelling: `Morvex.com`, `morvex.com` and `MORVEX.COM` become
`Domain1.example`, `domain1.example` and `DOMAIN1.EXAMPLE` - obviously the same
thing to the LLM, and each reverses to its exact original. A configured client
name that is another configured name plus generic corporate words reuses its
placeholder (`Morvex Technologies` -> `Client1 Technologies`).

**Abbreviations stay linked.** A config `aliases` map ties an abbreviation to
the client name it stands for; its placeholder is built from that name's
placeholder, so the reader sees one organisation:

```json
"aliases": {"MT": "Morvex Technologies", "MTI": "Morvex Technologies"}
```

`Morvex Technologies, Inc.'s (MT)` then becomes `Client1 Technologies,
Inc.'s (C1T)`, and `MTI` becomes `C1TI`. `--suggest-config` writes these links
for initialisms it finds next to a company name with a legal suffix, once
both terms are in `client_names` - including on a re-run over an existing
config.

**Network structure survives.** Each original network maps onto a placeholder
block of the same size and addresses keep their host bits inside it, so:

* hosts stay inside their subnets (`10.30.1.61` in `10.30.1.0/24` becomes
  `10.202.1.61` in `10.202.1.0/24`),
* nested ranges stay nested and unrelated ranges never overlap,
* written ranges stay valid (`192.0.2.208-214` -> `198.18.7.208-214`),
* CIDRs written with host bits keep them (`172.16.82.0/20` -> `10.201.82.0/20`).

An address with no enclosing network in the text gets an implicit one (internal
/16, external /24), so hosts that share a subnet keep sharing one. Internal
addresses (RFC1918, CGNAT, link-local, loopback) map into `10.200.0.0/13` and
up; external ones into the reserved, public-looking `198.18.0.0/15` (then the
RFC 5737 ranges). IPv6 gets the same treatment (`fd00::/16` internal,
`2001:db8::/32` external). Placeholder blocks are never allocated on top of a
network the vault has seen as an original, so a client that really uses
`10.200.x` does not collide.

`--unredact` also maps back addresses and CIDRs the vault never issued but that
fall inside a placeholder block - so when the LLM proposes `10.202.1.62` or
`10.202.1.0/25`, you get the real `10.30.1.62` / `10.30.1.0/25` back.

## Config file (JSON or TOML)

```json
{
  "client_names": ["Globex Industries", "Globex"],
  "people": ["Jane Doe"],
  "hostnames": ["FILESRV02", "EXCH2019"],
  "usernames": ["svc_backup"],
  "domains": ["acme-corp.com"],
  "extra_terms": ["Project Zeus"],
  "allow": ["VMware"],
  "disabled": ["ccard"],
  "llm": { "enabled": true, "url": "http://localhost:3000", "model": "gpt-oss:20b" }
}
```

See `examples/config.example.json`.

## Building a config interactively

You don't have to write the config by hand. `--suggest-config` reads a log or
document and proposes terms a regex would miss, verifies each one actually
appears in the text, then lets you review them. Two sources feed it:

* **Document structure (always on, no LLM needed):** organisations written
  with a legal suffix (`Morvex Technologies, Inc.`), their distinctive short
  form (`Morvex`) and initialisms in use (`MT`, `MTI`); people named in
  `To:`/`From:`/`Name:` fields, in contact-table rows that also hold an e-mail
  or phone number, and in signature blocks.
* **The local LLM:** client/company names, project codenames, person names,
  bare internal hostnames.
* **A GLiNER service (optional, `--ner-url`):** a span-extraction model such
  as `nvidia/gliner-pii` finds people, organisations, hostnames, usernames and
  project names with exact offsets - usually better recall on names than a
  chat model, and fast. Point it at anything serving `POST /v1/detect`
  (`{text, labels, threshold}` -> `{entities: [...]}`), e.g. NVIDIA's
  gliner-pii container or a small self-hosted wrapper:

  ```bash
  ssh -fN -L 8090:127.0.0.1:8090 gpu-host        # service bound to localhost there
  redactor --suggest-config roe.md --config engagement.json --ner-url http://localhost:8090
  redactor --check-llm --ner-url http://localhost:8090   # health check
  ```

  Set it once with `REDACTATOR_NER_URL` or in the config:
  `"ner": {"url": "http://localhost:8090", "labels": ["person", "organization", "hostname"], "threshold": 0.3}`.
  Legal suffixes are trimmed from organisations (`Morvex Technologies, Inc.` ->
  `Morvex Technologies`); e-mails, phones and IPs are left to the regex layer.

```bash
redactor --suggest-config engagement.log --config engagement.json
```

For each suggestion you get `[Y]es / [n]o / [c]ategory / [a]ll / [q]uit`
(Enter accepts). `[c]` lets you move a term to a different bucket, including
`people` and `allow` (never redact). Accepted terms are merged into `engagement.json`
(created if absent, existing terms preserved, written mode `0600` because the
list itself is client-identifying). Run it again later and only genuinely new
terms are offered.

Non-interactive and offline options:

```bash
redactor --suggest-config engagement.log --config engagement.json --yes   # accept all
redactor --suggest-config engagement.log --config engagement.json --no-llm # pattern fallback
```

**Product check.** When an LLM is available, each suggested name (not people,
not structural client finds) is checked on its own: is it a third-party
product, and if so, who makes it? It is deliberately conservative, because a
wrong "product" verdict leaves a client term readable:

* short all-caps abbreviations (`QTD`, `QPS`, `XRT`) are never flagged;
* a "product" answer without a named vendor is ignored;
* a vendor that is one of the suggested client names is ignored;
* one request per term, so a verdict does not depend on what else was found.

Flagged names (`Rubrik`, `PureStorage Flash Array`) are listed in a note,
default to **No** in the review, and are skipped by `[a]ll` and `--yes`; you
can still accept one with `y`. `--keep-products` turns the check off.

With `--no-llm` (or if the model is unreachable) the structural finds are
joined by pattern-based candidates: capitalised or digit-bearing tokens the
regex layer did not already catch. Generic acronyms (`NIST`, `BIOS`, `CEO`,
`SMTP`, ...), ordinary words written in capitals (`ENGAGEMENT` when
`Engagement` also appears) and field labels (`SUBJECT:`) are filtered out;
tokens with a digit or hyphen are offered as hostnames, the rest as extra terms.

## Live logs

`--follow` redacts a log while it grows, one line at a time. It reads the file from the start, waits for complete lines, and keeps going until Ctrl-C or SIGTERM. Use `-` as input to read a pipe instead.

```sh
# a session recorded with script(1)
script -qf ~/eng/session.log
redactor --redact ~/eng/session.log ~/eng/session.red --follow --config config.json --vault vault.json

# iTerm2: follow the whole session log folder; one redacted file per session
redactor --redact ~/eng/morvex/iterm ~/eng/morvex/redacted --follow --config config.json --vault vault.json

# tmux: redact the pane as it is written, no raw copy on disk
tmux pipe-pane -o 'redactor --redact - ~/eng/pane.red --follow --config config.json --vault vault.json -q'
```

### iTerm2

Turn on Settings > Profiles > Session > "Automatically log session input to files". Point Folder at a per-engagement folder so old engagements are not swept in. The Raw data, Plain text and asciinema formats are supported; HTML is not. Raw data keeps colours and lets the cleaner replay backspace edits. asciinema logs are decoded to their output events and written as `.txt`.

With a folder as input:

- Every file matching `--glob` (default `*`, hidden files skipped) is followed, and new sessions are picked up as they open.
- Each log is written to the same name in the output folder (created 0700, files 0600). All sessions share one vault, so a host gets the same placeholder in every tab.
- Read offsets are kept in `OUTPUT/.redactor-follow.json`. A restart carries on where it stopped and does not repeat lines.
- `--new-only` skips what existing logs already hold at the first start.

Behaviour:

- Terminal noise is cleaned by default. Titles, bracketed paste and cursor moves are dropped, and `\r`, backspace and erase-line are replayed so a corrected command (`MVXDX<BS>C01`) is redacted as typed. SGR colours are kept. `--raw-terminal` turns this off.
- PEM private key blocks are held until their END line, so the whole key is redacted together.
- The LLM and GLiNER detectors are off in live mode. Only the config, the vault and the built-in rules apply.
- The config file is reloaded when it changes. Add a term with `--suggest` or by hand and later lines pick it up; lines already written are not rewritten.
- The vault is saved every few seconds while new entries appear, and again on exit.
- A line with no newline is held until the next newline or until exit.
- Truncation and rotation (inode change) restart reading from the top of the new file.

The raw log still exists if you follow a file or an iTerm2 folder; keep that folder on an encrypted volume and delete it when the engagement ends. Use the tmux or pipe form when the original must not touch disk, and if you changed the config mid-session, run a normal `--redact` over the raw log afterwards to redo the early lines.

## The vault

The mapping lives in a vault file (default
`$XDG_CACHE_HOME/redactator/vault.json`, i.e. `~/.cache/redactator/vault.json`).

* Both commands share it, so placeholders stay consistent **across files** in one
  engagement. Use `--vault PATH` to keep a separate vault per engagement, and
  `--reset` to start fresh.
* **It contains your real secrets in clear text** - that is what makes reversal
  possible. It is written `0600`. Keep it safe and delete it when you are done.
* Vaults written before subnet-consistent IP mapping (format version < 3) still
  work, but their old IP placeholders do not nest; the CLI notes this. Start a
  fresh `--vault` (or `--reset`) per engagement for consistent results.

## Python API

```python
from redactator import Config, Vault, redact, unredact

cfg = Config(client_names=["Globex"], domains=["acme-corp.com"])
cfg.llm_enabled = False
vault = Vault()

result = redact(open("in.log").read(), vault, cfg)
print(result.text, result.categories)

restored, n = unredact(result.text, vault)
```

## Supported input

Raw text, Unicode (UTF-8; arbitrary bytes round-trip via surrogate-escape),
colour-coded terminal logs (ANSI), `.txt`, `.md`, `.log`, `.json`, and similar.
JSON stays valid after redaction. Everything is treated as text, so the format
does not need to be declared.

## Limitations

* Reversal is only as good as the vault - lose it and you cannot restore.
* Detection is best-effort. It errs toward over-redaction for safety, but review
  the output before sharing, especially free-form prose with no config terms.
* A token split *across* an ANSI escape is left intact rather than corrupted.
* The registered-domain split uses a small built-in public-suffix set.
* IP placeholders are not protected when you redact already-redacted text: a
  real client address can look exactly like one (`10.200.x.x`), and leaking it
  would be worse. Redact the raw source, not a previously redacted copy.
* Only text is redacted. Screenshots and other media a document points to
  (`media/image6.png`) are untouched and can show usernames, hashes and IPs:
  share the redacted text, not the media folder.
* Short CLI flags (`-p`, `-u`) are not treated as credentials (`nmap -p 445`
  would be a false positive); use config terms or `--password`-style flags.

## Development

```bash
python3 -m unittest discover -s tests     # or: pytest
bash examples/demo.sh                      # end-to-end demo
```

## License

MIT
