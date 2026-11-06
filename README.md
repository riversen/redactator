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
| `domain` | `dc01.acme-corp.com` (host labels redacted, generic ones kept) |
| `email` | `jane.doe@acme-corp.com` (split into user + domain) |
| `mac` | `00:0C:29:AB:CD:EF` |
| `username`, `netbios` | `ACME\jsmith`, `user=jsmith`, `"user":"jsmith"` |
| `hostname` | `\\FILESRV02\share`, `hostname: DC01`, FQDN host labels |
| `password` | `password=...`, `pwd:...`, `"password":"..."` |
| `hash` | NTLM, `LM:NT` pairs, secretsdump lines, `/etc/shadow`, bcrypt, `$6$...` |
| `token`, `awskey`, `jwt` | `api_key=...`, `AKIA...`, `eyJ...` |
| `privkey` | PEM `BEGIN ... PRIVATE KEY` blocks |
| `sid`, `uuid`, `ccard` | `S-1-5-21-...`, GUIDs, Luhn-valid card numbers |

Plus any exact **client names, hostnames, usernames, domains or extra terms**
you list in a config file - the most reliable signal, because you know them.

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
| `acme-corp.com` | `client1.example` |
| `dc01.acme-corp.com` | `host01.client1.example` |
| `jsmith` | `user1` |
| `00:0C:29:AB:CD:EF` | `02:...` (locally-administered) |
| `8846f7eaee8fb117...` (NTLM) | same-length random hex |

Same input + same vault always produce the same placeholders.

**Internal and external IPs stay distinguishable.** Internal addresses (RFC1918,
CGNAT, link-local, loopback) map into a private-looking `10.200.x` block;
external addresses map into a reserved, public-looking block starting `198.18`,
so the two never share their first two octets. IPv6 gets the same split: ULA and
link-local map to `fd00::`, global addresses to the `2001:db8::` documentation
range. CIDR prefixes are preserved.

## Config file (JSON or TOML)

```json
{
  "client_names": ["Globex Industries", "Globex"],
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

You don't have to write the config by hand. `--suggest-config` reads a log and
uses the local LLM to propose terms a regex would miss (client/company names,
project codenames, person names, bare internal hostnames), verifies each one
actually appears in the text, then lets you review them:

```bash
redactor --suggest-config engagement.log --config engagement.json
```

For each suggestion you get `[Y]es / [n]o / [c]ategory / [a]ll / [q]uit`
(Enter accepts). `[c]` lets you move a term to a different bucket, including
`allow` (never redact). Accepted terms are merged into `engagement.json`
(created if absent, existing terms preserved, written mode `0600` because the
list itself is client-identifying). Run it again later and only genuinely new
terms are offered.

Non-interactive and offline options:

```bash
redactor --suggest-config engagement.log --config engagement.json --yes   # accept all
redactor --suggest-config engagement.log --config engagement.json --no-llm # pattern fallback
```

With `--no-llm` (or if the model is unreachable) it falls back to pattern-based
candidates: host-like tokens the regex layer did not already catch. That is
deliberately conservative - it skips hashes, keys and already-detected values -
so the LLM is where the real discovery of names happens.

## The vault

The mapping lives in a vault file (default
`$XDG_CACHE_HOME/redactator/vault.json`, i.e. `~/.cache/redactator/vault.json`).

* Both commands share it, so placeholders stay consistent **across files** in one
  engagement. Use `--vault PATH` to keep a separate vault per engagement, and
  `--reset` to start fresh.
* **It contains your real secrets in clear text** - that is what makes reversal
  possible. It is written `0600`. Keep it safe and delete it when you are done.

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

## Development

```bash
python3 -m unittest discover -s tests     # or: pytest
bash examples/demo.sh                      # end-to-end demo
```

## License

MIT
