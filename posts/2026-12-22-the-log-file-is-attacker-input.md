---
title: "The Log File Is Attacker Input"
date: 2026-12-22
type: research
tags: [DFIR, Log Analysis, Detection Engineering, Secure Coding]
---

Sometimes you just have a web log and a question: is there anything in here I should worry about? No pipeline, no `SIEM` onboarding, only a file. `LogLens` is what I built for that moment ... drop in an `IIS`, Apache or Nginx access log and see what deserves a closer look.

The interesting part is that the thing you're analysing was partly written by whoever attacked you.

## Nothing leaves the browser

Access logs are full of client IPs, usernames in paths and the occasional token in a query string. So there is no upload. Parsing happens in the page, and a `Content-Security-Policy` with `connect-src 'none'` stops scripts on the page from opening connections. The only outside thing it loads is a web font.

## A hostile line should stay a line

A request for `/?q=<img src=x onerror=alert(1)>` ends up in your log. A viewer that renders log lines as `HTML` runs it, on the analyst's machine. `LogLens` only ever writes log content with `textContent`.

The export has the same problem in a different costume. A field that starts with `=` can turn into a formula when the `CSV` is opened in Excel, so those cells get a quote in front.

## Decode twice, then match

Attackers don't send `../../etc/passwd` in the clear if they can help it. `%252e%252e%252f` is that same `../` encoded twice. The rules run after two rounds of decoding, so both layers come off before anything is matched.

## What it flags

Path traversal, command execution, `SQL` and script injection, `JNDI` strings, probes for files like `/.env`, scanner user agents, possible webshell `POST`s and bursts of `401`, `403` and `404`. Every flag shows why it fired and the raw line behind it. From there you can filter, export or copy the public IPs into `IOCLens`.

## What it misses

This is pattern matching for triage, and it's worth being blunt about that. A successful login right after a burst of failures isn't flagged. A webshell driven by `GET` with `base64` parameters can walk straight past. `POST` bodies aren't in the log, so nothing can check them.

No finding doesn't mean clean.

## Takeaway

Treat evidence as hostile input. Render it as text, keep it local, decode before you match, and say plainly what your tool can't see.

`LogLens` is [here](https://shenanigo.github.io/lens/log/), and the code is on [GitHub](https://github.com/shenanigo/lens/tree/main/log). There's a sample button if you don't have a log handy.
