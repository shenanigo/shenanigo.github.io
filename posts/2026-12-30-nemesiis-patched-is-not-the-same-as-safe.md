---
title: "NemesIIS: Patched Is Not the Same as Safe"
date: 2026-12-30
type: research
tags: ["NemesIIS", "IIS", "Vulnerability", "Incident Response"]
---

NemesIIS (CVE-2026-142748) lets an unauthenticated attacker run code on IIS servers with ASP.NET on .NET Framework. Microsoft released the fix on 8 December 2026, and attackers are actively exploiting the flaw. My short version for anyone running such a server: install the update, reboot, then check whether someone got there first.

## How it works

The problem sits in the runtime compilation pipeline of ASP.NET, as [Microsoft describes it](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/). A crafted HTTP request manipulates the path and carries inline VB code, which changes the source that ASP.NET generates at runtime. The IIS worker process `w3wp.exe` then starts the compiler `vbc.exe` and loads the resulting `App_Web_*.dll`. From that point the attacker's code runs with the permissions of the application. [CERT-EU](https://cert.europa.eu/publications/security-advisories/2026-024/) lists a CVSS score of 9.8.

What makes this one uncomfortable is that it is a platform flaw. A server does not need a custom application to be exposed, and products such as Exchange Server and SharePoint Server are affected too.

It is easy to confuse with CVE-2026-105519, a separate IIS flaw with its own [out-of-band Windows update](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now) from 10 December. You need both.

## How much is still open

On 15 December Microsoft reported a self-propagating worm going after internet-facing servers. It drops a loader called `iis.exe`, creates scheduled tasks running as SYSTEM and tries to add Defender exclusions. Microsoft also saw the agentic framework ARTEX in many attacks.

The exposure numbers are sobering, but they need context. According to Censys data from 11 December, [summarised by WZ-IT](https://wz-it.com/en/blog/nemesiis-cve-2026-142748-net-framework-iis-vulnerability-measures/):

| ASP.NET services | Switzerland | Worldwide |
| --- | --- | --- |
| Total seen | 59,354 | 13,207,517 |
| Unpatched build | 1,224 | 554,878 |
| Fixed build | 1,702 | 218,772 |

Most services do not reveal their build, so they count as neither patched nor unpatched. In Switzerland only 2,926 showed one, and 42% of those were still unpatched. This is a single national snapshot, and it counts services rather than servers.

I also ran my own count. On 27 December 2026, a Shodan search for `country:CH product:"Microsoft IIS httpd"` returned 16,620 results. Of these, 11,894 (about 72%) reported IIS 10.0. At least 2,024 (about 12%) reported IIS 8.5, 7.5, 7.0 or 6.0, all from Windows generations that are out of support.

Adding `"X-AspNet-Version"` to the query narrows this to 1,046 results (about 6%) that openly announce ASP.NET. Among them, 109 reported IIS 8.0 or 8.5, the generation of Windows Server 2012 and 2012 R2, which have no listed fix for NemesIIS. Those are the ones I would worry about first. A result is not the same as a server: one host can appear more than once, so the number of machines behind the 109 is lower.

I reported the search to the Swiss Federal Office for Cybersecurity (BACS). They had already sent notifications about this CVE in early December, and used the query to notify some additional systems that were still reachable. Many others had been unreachable since early December, so search engine results can overstate what is still online.

These are internet-facing services, not confirmed vulnerable servers. Many servers hide the ASP.NET header, so 1,046 is likely an undercount of ASP.NET use. Neither count shows whether a system is patched, and both can include honeypots.

## Patching and verifying

Install the December .NET Framework update that matches your Windows and .NET version, then reboot. Recycling app pools or restarting IIS is not enough.

I would not stop at the list of installed updates. Check the library itself:

```powershell
(Get-Item 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll').VersionInfo.ProductVersion
```

Compare the result with the [fixed build for your platform](https://wz-it.com/en/blog/nemesiis-cve-2026-142748-net-framework-iis-vulnerability-measures/). Server 2019 and 2022 with .NET 4.8, for example, need 4.8.4813.0 or later.

Windows Server 2012 and 2012 R2 have no listed fix, so plan to isolate or replace them. If you cannot patch something yet, restrict access to the application until you can.

## Check for compromise

Look for `w3wp.exe` starting a compiler or shell, unexpected scheduled tasks and new Defender exclusions. [Microsoft's article](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) has hunting queries and indicators.

If you find signs of compromise, rotate the ASP.NET `machineKey` values and remove Defender exclusions you did not set. Patching alone does not take access away from someone who already has it.

## What I take from it

The hard part is rarely the update itself. It is knowing which servers run IIS with ASP.NET, including the ones hidden inside vendor products, and who is responsible for each of them. I would measure progress by verified builds after a reboot rather than by closed tickets, and treat any internet-facing server that was patched late as possibly compromised.
