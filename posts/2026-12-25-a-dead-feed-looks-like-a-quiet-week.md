---
title: "A Dead Feed Looks Like a Quiet Week"
date: 2026-12-25
type: research
tags: [Threat Intelligence, Secure Coding, Monitoring]
---

In the last post about `ThreatLens` I left one thing open: a source could stop delivering and the page would never say so. It was not a theoretical problem.

When I looked, sources were missing. `SANS ISC` pointed to a feed URL that returned a `404`. So did `Google TAG`, whose posts now live in the Google Threat Intelligence feed. `MalwareBazaar` and `URLhaus` now want an `Auth-Key`, and my code sent none. The page still loaded, showed plenty of items and looked fine.

## Why nothing complained

Every fetcher had a `try` / `catch`, which sounds careful. But `fetch` does not throw on a `404`. The code took the error page, searched it for `<item>` tags, found none and returned an empty list:

```js
const res  = await fetch(url);
const text = await res.text();
return parseRSS(text, "SANS");   // 404 page in, [] out
```

No exception, so not even a line in the server log.

## What it does now

The status code is checked, and errors are allowed to fail:

```js
const res = await fetch(url, options);
if (!res.ok) throw new Error(`HTTP ${res.status}`);
```

Each source then reports one of three states: `ok` with an item count, `empty` if it answered but nothing could be parsed, or `failed` with the reason. The dashboard shows all of them above the list, and a broken result is only cached for ten minutes instead of six hours.

`empty` matters as much as `failed`. A site can answer `200` with a redesigned page, and the status code will not tell you.

The `SANS` and `Google` URLs are fixed. I removed the two `abuse.ch` sources for now.

## What it still misses

A feed that keeps serving old items counts as `ok`. The newest date per source is in the tooltip, but nobody gets warned about it.

## Takeaway

This is the same problem as a log source that stops sending to a `SIEM`. The absence of events is not the absence of activity. Anything that collects data should say when it collected nothing.
