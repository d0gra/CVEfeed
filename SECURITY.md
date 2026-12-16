# Security policy

The full policy, including scope, safe harbor, response times and how CVE IDs are handled, is at
**https://cve.zerocrew.in/security**.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately through
[GitHub private vulnerability reporting](https://github.com/d0gra/CVEfeed/security/advisories/new).

Include the affected URL, API route, MCP tool or file, steps to reproduce, the impact you have
shown, and whether you would like to be credited.

## What to expect

- We acknowledge your report within **3 business days**.
- We confirm or rule out the issue and give a CVSS v4.0 severity within **10 business days**.
- We publish an advisory when the fix is deployed, or **90 days** after acknowledgement, whichever
  comes first, unless we agree a different date with you.
- If you want credit, we credit you in the advisory. This project has no bug bounty.

## Scope

In scope: the cvefeed website, the `/api/` routes, the MCP server and its OAuth flow, accounts and
the proof-of-concept submission flow, and the code in this repository.

Out of scope: vulnerabilities in the third-party software the feed lists (report those to the
vendor or its CNA), data errors copied from upstream registers (open a normal issue), denial of
service, social engineering, and scanner findings with no demonstrated impact.

## CVE IDs

For confirmed vulnerabilities that users must act on, we request a CVE ID through GitHub Security
Advisories and publish the advisory in this repository's
[security advisories](https://github.com/d0gra/CVEfeed/security/advisories).
