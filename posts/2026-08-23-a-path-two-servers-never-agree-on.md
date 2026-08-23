---
title: "A Path Two Servers Never Agree On"
date: 2026-08-23
type: research
tags: [SharePoint, SOAP, WAF, Attack Surface, Detection Engineering]
---

In the last post I wrote about `_vti_bin`, the folder every SharePoint install ships with and almost nobody actually checks. The point wasn't that the folder is secret. It's documented, it's been written about for years, and any decent enumeration pass will find it in minutes. The point was that "documented" and "checked" are different things, and most environments never quite get from one to the other.

This post is about the next step past enumeration: what happens when you actually start testing what you found. Specifically, it's about a failure mode that shows up constantly on old, unglamorous service surfaces like SOAP endpoints, and almost never gets the attention it deserves, because it isn't really a vulnerability in the endpoint at all. It's a disagreement between two servers about what a URL means.

## Two readers, one request

Most production web stacks have more than one thing looking at an incoming HTTP request before it reaches the application. There's a reverse proxy, maybe a WAF, maybe a load balancer, and then finally the backend that actually does something with the path. Each of these layers parses the URL. Each of them decides, independently, what the "real" path is: where the query string starts, how encoded characters get decoded, what a trailing slash or a stray dot-segment does to the resolved location.

The assumption baked into most security architectures is that all of these layers agree. The WAF blocks `/admin.php`, so `/admin.php` is blocked, full stop. That assumption is usually close enough to true that nobody questions it. It is not always true, and the gap between "usually true" and "always true" is exactly where this class of bug lives.

A restriction that only one layer enforces isn't a restriction. It's a suggestion the backend hasn't heard about yet. If the WAF normalizes a path one way and the backend normalizes the same bytes a different way, you can end up with two requests that look identical to a human, resolve to the same backend resource, and get evaluated completely differently by the layer that was supposed to gate access to it. Publicly documented cases of this pattern go back years: internal APIs reached through a path a front-end proxy thought it had blocked, admin panels exposed because a trailing segment normalized away on one side of the stack but not the other. None of it requires a novel technique. It requires two components that were configured, tested, and shipped separately, each assuming the other one sees the world the same way.

## Why SOAP surfaces are a disproportionately good place to look

This isn't a SOAP-specific bug class. But legacy SOAP and WCF surfaces are a disproportionately good place to find it, for a few boring, structural reasons.

First, they're old. Endpoints like the ones sitting under `_vti_bin` predate most of the security tooling that gets pointed at an application today. WAF rulesets tend to get written and tuned against whatever traffic pattern is common now: REST, JSON, modern auth flows, not against `SOAPAction` headers and XML envelopes from a decade ago. A rule that reliably catches a REST-style path traversal attempt may simply never have been exercised against the SOAP surface at all.

Second, they're rarely re-reviewed. A service that was deployed once, works, and hasn't caused an incident tends to fall off the list of things anyone re-tests. Hardening reviews focus on what's new or what's loud. A quiet, ISAPI-era web service that nobody remembers configuring is exactly the kind of thing that gets carried forward from one hardening pass to the next without anyone actually poking at it again.

Third, and most importantly: these are usually exactly the kind of endpoints sitting behind a WAF that was configured for something else entirely. The access control decision has been outsourced to a layer that was never really tested against this specific traffic shape. That's not a criticism of any one WAF product, it's a structural gap that shows up wherever a general-purpose security control is asked to gate a very specific, very old surface it wasn't built with in mind.

## What testing this actually looks like

The useful move here isn't "run a scanner against it and see what lights up." It's slower and less automatic than that, but it's not complicated either.

Confirm what the WAF or proxy is actually blocking, not what you assume it's blocking. Send the request you expect to be denied and check the response is genuinely a block, not just a generic error page that happens to look like one.

Then vary the path in ways that shouldn't change its meaning to a correctly implemented backend: a trailing segment, a repeated slash, a relative path component, a different encoding of the same character, and check whether the backend still resolves it to the same resource while the WAF's decision changes. You are not looking for a clever payload. You are looking for the two layers disagreeing about what "the same request" means.

Do this for every distinct service path, not just the ones you expect to be sensitive. The whole reason this matters on a surface like `_vti_bin` is that there are a lot of individual endpoints, each with its own binding and its own history, and a rule that holds for one of them doesn't necessarily hold for the next.

And when you find a gap, the fix is almost never "add another WAF rule." Another rule is another layer that can itself fall out of sync with the backend. The more durable fix is making sure the backend enforces its own access control regardless of what arrived in front of it. The WAF should be defense in depth, not the entire depth.

## What this means if you're defending, not testing

If you run legacy service surfaces like this, the WAF configuration is not the control. It's one layer of one control, and the question worth asking isn't "do we have a rule for this," it's "does our backend enforce this restriction on its own, independent of anything upstream." A few concrete things worth doing:

Don't trust that a block page means the backend is unreachable via a different path shape. Test it. Log path variants that resolve to the same backend endpoint through different literal URLs, that pattern is unusual enough on most networks to be a cheap, high-signal detection, the same way unexpected SOAP method calls were in the last post. And treat any legacy or infrequently-reviewed service surface as a standing question, not a one-time check. The fact that it passed a review two years ago tells you very little about whether the WAF and the backend still agree on what a URL means today.

None of this is exotic. It's the same theme as the folder nobody opens: the risk isn't usually a clever new bug, it's an old assumption that stopped being checked once everyone agreed it was fine.
