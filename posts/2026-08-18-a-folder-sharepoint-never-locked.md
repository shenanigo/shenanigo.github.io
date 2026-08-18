---
title: "A Folder SharePoint Never Locked"
date: 2026-08-18
type: research
tags: [SharePoint, SOAP, Attack Surface, Enumeration, Detection Engineering]
---

Every SharePoint install ships with a folder most people have never opened on purpose. It sits at `/_vti_bin`, it has been there since the FrontPage Server Extensions days, and it quietly maps a whole set of legacy SOAP and WCF web services directly onto the internet-facing web application. Ask most defenders what is running under `_vti_bin` on their own farm and you will usually get a shrug. Ask most pentesters and you will get a slightly guilty look, because everyone knows it is there and almost nobody enumerates it properly on the first pass.

That gap is the reason I wanted to write this. Not because the surface is secret. It is not. It shows up in enumeration cheat sheets, it shows up in disclosed CVEs, it has been written about since at least the Sparty tooling era. But "documented somewhere" and "checked by default" are two very different things, and `_vti_bin` sits firmly in the first category for most environments I have looked at.

## What is actually in there

`_vti_bin` is a virtual directory that maps to a physical folder full of ISAPI and ASP.NET web service files. Depending on the SharePoint version you will find classic `.asmx` SOAP services like `Lists.asmx`, `UserGroup.asmx`, `Webs.asmx`, and `WebPartPages.asmx`, alongside newer WCF `.svc` endpoints like `client.svc`. Some of these predate modern claims-based authentication entirely. Others were built for SharePoint Designer and never really got a second security pass once the ecosystem moved on to Graph and REST.

The practical effect is that a single SharePoint deployment can expose dozens of distinct service surfaces, each with its own methods, its own auth expectations, and its own history of being an afterthought during hardening reviews. Most hardening guides talk about `_layouts`. Comparatively few spend real time on `_vti_bin`.

## Mapping the surface without guessing

You do not need insider knowledge to find out what is exposed. A handful of low-noise requests will tell you most of what you need:

A request to `/_vti_bin/spdisco.aspx` will often return a discovery document listing available services. Direct requests to well-known service names such as `/_vti_bin/Lists.asmx` or `/_vti_bin/UserGroup.asmx` will confirm whether the classic SOAP layer is still reachable, and the response headers alone tell you whether you are dealing with ASMX or a WCF binding. Pulling `/_vti_bin/client.svc` and inspecting the response will confirm the newer WCF surface is present too.

None of this requires authentication to observe. Whether the services themselves require authentication once you start calling methods is a separate and more interesting question, and it varies a lot by farm, by version, and by how carefully the web.config was hardened after install. The SharePoint Diary write-ups on locking down `_vti_bin` exist precisely because the out-of-the-box behavior has, at various points, allowed more anonymous interaction than administrators expected.

## Why this keeps mattering

This is not a hypothetical attack surface. It has been the actual root cause, or at least a component of the root cause, in more than one disclosed SharePoint vulnerability. BI.ZONE's analysis of CVE-2024-38227 traced the vulnerable code path to a WCF service reachable through `_vti_bin`, reached via a binding that was not obvious from the outside until someone went looking. The 2025 ToolShell chain, one of the more severe SharePoint exploitation waves in recent memory, also involved an `_vti_bin` endpoint using the `ExcelDataSet` class as part of the deserialization path that led to remote code execution.

Older research told the same story with different services. Enumeration of `UserGroup.asmx` has been used to pull group membership for a target account without needing much more than a valid session, which is exactly the kind of quiet reconnaissance step that does not trip many alerts. None of these are exotic techniques. They are old services, doing exactly what they were built to do, in a context nobody remembered to keep watching.

## What this means if you are defending, not attacking

If you run SharePoint on-prem, the useful question is not "do we have a WAF rule for the latest CVE." It is "do we actually know what is reachable under `_vti_bin` on every farm we run, and does anything watch it." A few concrete steps:

Enumerate your own `_vti_bin` the same way an outsider would, including subsites, since the directory exists per site collection and hardening the root does not always propagate. Confirm whether anonymous access is genuinely denied at the service level, not just assumed denied because the site requires a login. Add logging and alerting on SOAP method calls and `SOAPAction` headers hitting these paths, since that traffic pattern is unusual enough on most networks to be a cheap, high-signal detection. And when you patch a SharePoint CVE, check whether the advisory mentions a `_vti_bin` component specifically, because that is a signal the vendor is still finding things in a part of the product most people stopped looking at years ago.

None of this is about a single bug. It is about a folder that has been part of SharePoint for two decades, still ships by default, and still gets treated as background noise by a lot of the people responsible for securing it. That is usually exactly the kind of surface worth spending an afternoon on.
