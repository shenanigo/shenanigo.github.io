---
title: "Ransomware Triage: The First 30 Minutes"
date: 2026-09-19
type: research
tags: [Ransomware, Malware Analysis, DFIR, Incident Response, Detection Engineering]
---

I found my last ransomware sample the boring way: a `ClickFix`-style lure, a fake CAPTCHA telling the user to paste something into Run, and a script that turns out to be a dropper. No case number, just a script on my desk and the question every analyst faces: what do you do with this before deciding whether to detonate it?

This is the triage discipline that decides whether detonation is worth the risk, and what to extract if it is.

## Why triage comes first

The instinct is to run it and see. That's usually premature. A botched detonation can burn a snapshot or tip off infrastructure watching for lookups. Triage answers three questions first: is this what it looks like, is it safe to study further, and what can static analysis alone tell you before taking on that risk. Hash the sample (`SHA256`) before touching anything else; that hash is the anchor everything else refers back to.

## Static analysis first

Everything starts air-gapped, not just firewalled. My sample was a script, not a binary, so this stage was fast: no packer, no `PE` headers, just plaintext to read line by line. What does it call out to? What does it write, and where? Mine laid out its own encryption logic in the clear, which told me what I was dealing with without detonating anything.

For a compiled binary, the tools differ but the goal doesn't: entropy analysis for packing, `PE` metadata, strings extraction for ransom note text, mutex names, hardcoded C2 addresses. None of it requires running the sample.

## Deciding whether to detonate

Static analysis tells you what a sample probably does; detonation tells you what it actually does, at higher risk. If static analysis already gives you a confirmed encryption routine and a recognizable pattern, detonation may add little beyond confirmation. When it's warranted, use a snapshotted VM with no route out, or a fake-internet setup (`INetSim`) that shows outbound calls safely. Snapshot before execution, always.

I haven't taken this step with my own sample. It's sitting at static analysis, confirmed but not detonated, because static analysis already answered what I needed.

## What to extract, if you do

- **Encryption behavior**: extension changes, targeted files vs. full walk, speed
- **Ransom note artifacts**: file names, paths, contact info, wallet addresses (often the most reusable IOCs)
- **Network behavior**: C2 callbacks, even failed ones, still name the intended domain
- **Process and file IOCs**: parent-child relationships, dropped hashes and paths, persistence mechanisms

## Turning findings into detection

Static findings alone (a string, a mutex, a registry key) can produce detection value without any IOC from detonation. In Sentinel/KQL, that means turning command-line patterns or file-write behavior into a hunting query, and confirmed indicators into watchlist entries. Even a `YARA` rule from static analysis alone is a legitimate artifact.

## Where this leaves my sample

Static analysis complete, encryption confirmed, family and full IOC set still open. That's not unfinished, it's what careful triage gets you before deciding whether detonation's added risk is worth taking.
