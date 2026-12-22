---
title: "My Threat Intel Dashboard Trusted Its Feeds"
date: 2026-12-22
type: research
tags: [Web, XSS, Threat Intelligence, Secure Coding]
---

`ThreatLens` is a small dashboard I built to pull security news and vulnerability feeds into one page. It loaded, it showed items, it looked fine. Then I went back and actually read the code ... the way I'd read someone else's.

A tool for tracking threats had a few problems of its own.

## The setup

One serverless function fetches the feeds (`CISA KEV`, `NVD`, `NCSC`, vendor blogs and so on) and turns them into a common shape: title, summary, severity, link. A single HTML page takes that JSON and draws it. Not much to it, which is probably why I never looked twice.

## Feed text, straight into the page

The front end built each item as a string and handed it to `innerHTML`:

```js
`<div class="threat-summary">${t.summary}</div>`
```

No escaping. The `RSS` sources did go through a cleanup step first:

```js
.replace(/<[^>]+>/g, "")
```

That looks like sanitising and isn't. It only removes things that have a closing `>`. A tag that's left open slips through, and the browser happily finishes it off using the markup around it. The `JSON` sources didn't even get that much. Link URLs weren't checked either, so a `javascript:` link would have been rendered as a normal title.

I never saw a feed send anything hostile. But that isn't the bar. These are strings written by other people, fetched from other people's servers, and `CVE` descriptions routinely quote payloads like `<script>` because that's what they're describing. One compromised or careless source and someone else's markup runs on my page.

The fix is boring, which is how it should be: decode the entities the feeds send, escape everything before it touches the page, and only allow `http` and `https` links.

```js
function safeUrl(value) {
  return /^https?:\/\//i.test(decodeEntities(value).trim()) ? esc(value) : "";
}
```

## "Latest" that wasn't

The `NVD` panel was meant to show recent critical CVEs. The code asked for the last seven days and kept the first ten results:

```js
data.vulnerabilities.slice(0, 10)
```

`NVD` returns them oldest first. So on any busy week I was looking at the ten *oldest* criticals in the window, and the newest ones ... the ones you actually open a dashboard for ... never showed up. Sort by publish date, then cut. Three lines.

This one bothers me more than the `XSS`. Nothing errors, nothing looks broken, and the data is real. It's just the wrong data.

## Sources that quietly said nothing

Several of the feeds in the code weren't returning anything. Every fetcher catches its own errors, logs to the server console and returns an empty list. Good for keeping the page up, bad for noticing anything. The header still advertised a source that contributed zero items.

That one is still open. The better version shows per source whether it answered, so an empty feed looks different from a quiet week.

## While I was in there

The low severity items were never counted. The stack filter was a placeholder that said it was in progress. The report export existed in the code with no button to reach it. All three are sorted now, and the stack keywords stay in your browser ... a list of what you run isn't something that belongs in a public repo.

## Takeaway

Threat intel is untrusted input. It's easy to forget because it arrives from names you trust and it's *about* security. Escape it like you would a comment box, check that "latest" means latest, and make a dead source loud.

The code is on [GitHub](https://github.com/shenanigo/threatlens), and the dashboard is [here](https://threatlens-pied.vercel.app/).
