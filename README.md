![authzdrift: REST refuses, MCP answers anyway](https://raw.githubusercontent.com/hiiamyash/authzdrift/main/assets/banner.png)

# authzdrift

[![CI](https://github.com/hiiamyash/authzdrift/actions/workflows/ci.yml/badge.svg)](https://github.com/hiiamyash/authzdrift/actions/workflows/ci.yml)

**Finds data that an app's MCP tools hand to a user whom its own REST API refuses.**

Many web apps now have two doors to the same data: the REST API, and MCP tools for AI agents.
The REST door has had years of permission checks. The MCP door is often new code that calls the
database directly, and a check gets left out.

authzdrift signs in as several users, asks both doors for the same objects, and reports where the
answers disagree. The REST API is the oracle, so **you do not write an access policy**.

![Alice reads her document over REST. REST refuses Bob the same document with a 404, but the MCP tool get_document returns its title and body to Bob. That is a finding.](https://raw.githubusercontent.com/hiiamyash/authzdrift/main/assets/how-it-works.png)

## Try it

Python 3.11 or later. The demo scans a deliberately vulnerable app on localhost.

```bash
pip install authzdrift
authzdrift demo            # finds 5 planted bugs
authzdrift demo --secure   # the same app, fixed: finds none
```

![Output of authzdrift demo, showing three of the five confirmed findings: an admin function open to everyone, a document returned to the wrong user, and a leaked salary field.](https://raw.githubusercontent.com/hiiamyash/authzdrift/main/assets/demo.png)

## Scan your app

> Only scan systems you own or are authorised to test.

```yaml
# authzdrift.yaml
rest:
  base_url: https://staging.example.com
  openapi: /openapi.json
mcp:
  url: https://staging.example.com/mcp
identities:
  - {name: alice, headers: {Authorization: "Bearer ${ALICE_TOKEN}"}}
  - {name: bob, headers: {Authorization: "Bearer ${BOB_TOKEN}"}}
  - {name: admin, headers: {Authorization: "Bearer ${ADMIN_TOKEN}"}}
```

```bash
authzdrift plan authzdrift.yaml                       # which tool pairs with which operation
authzdrift scan authzdrift.yaml --json report.json
authzdrift replay authzdrift.yaml report.json         # after a fix: reproduced or fixed?
```

Use at least two ordinary users who own different data. Adding an admin lets the scanner confirm
function-level and field-level findings.
[examples/authzdrift.yaml](https://github.com/hiiamyash/authzdrift/blob/main/examples/authzdrift.yaml) shows every option, including apps without an
OpenAPI document, stdio servers, and separate credentials for each door.

| Exit code | Meaning |
| --- | --- |
| 0 | No findings, and at least one pair was verified |
| 1 | Findings |
| 2 | Bad input |
| 3 | Nothing was proved. This is not a pass |

Reports come as terminal text, Markdown, JSON or SARIF (`--format`).

## What it finds

| Finding | Example | CWE |
| --- | --- | --- |
| `object-bypass` | REST refuses Bob the document, MCP returns it | 639 |
| `function-bypass` | REST refuses non-admins, the MCP tool does not | 862 |
| `list-overexposure` | The MCP list includes other tenants' rows | 639 |
| `field-overexposure` | MCP returns `salary`, which REST strips | 213 |

It also requests nested objects through the wrong parent, such as someone else's task through your
own project.

## How it decides

1. **Pair** each read-only tool with a GET operation, by name and arguments. Ambiguous tools are
   listed, not guessed.
2. **Collect** object ids from the lists each user may read over REST.
3. **Ask** both doors for every object as every user.
4. **Compare content, not status.** A finding is *confirmed* only if MCP gave a user a value that
   REST gave to somebody else and never to that user. A polite refusal that returns "success" is
   not a finding. An error message that leaks the title is.
5. **Repeat** all the requests, so a value that merely changed mid-scan is dropped.

A pair counts as *verified* once a tool has returned data matching its REST operation. *Suspected*
findings lack a REST witness and need a human.

## Safety

- Only GET requests are sent to REST. Tools whose name or annotations suggest a write are not
  called. Tool names can mislead, so prefer a staging system.
- Requests go only to the hosts in your configuration. Redirects are not followed.
- Requests are limited to 20 a second by default.
- Reports hold field names, object ids and URL paths. They hold no credentials or leaked values.

## Limits

- **A bug present in both doors is invisible.** If REST is wrong too, nothing drifts. Test the
  REST API separately.
- Write operations are not tested, nor are MCP resources and prompts.
- Matching works on names. Unusual names need a `mappings` entry.
- Tokens must be obtained beforehand. There is no OAuth login flow.

## Evidence

**A real CVE.** [CVE-2026-121458](https://www.cve.org/CVERecord?id=CVE-2026-121458) is this exact
bug in the Instatic CMS: its MCP content tools skipped the ownership check that its HTTP API makes.
authzdrift confirms both affected tools in the vulnerable release and reports nothing in the fixed
one.

| Official image | `content_get_document` | `content_list_documents` | Pairs verified |
| --- | --- | --- | --- |
| Instatic 0.0.20 | confirmed | confirmed | 2 of 2 |
| Instatic 0.0.21 | clean | clean | 2 of 2 |

Reproduce it with Docker: `python research/reproduce_cve_2026_121458.py`. Instatic has no OpenAPI
document and names its rows differently in each door, so the script supplies the operations, the
two mappings and the object ids. This CVE was already public; authzdrift did not discover it.

**The bundled app.** 5 of 5 planted bugs found, with no false alarms on the fixed version, which
keeps six decoys that look like bugs. The app and the scanner share an author, so treat this as a
regression test and not as a measure of accuracy on unknown software.

## Related tools

- [overstep](https://github.com/kabiri-labs/overstep) tests MCP and REST against an access matrix
  that you write. It can catch bugs both doors share, and has many MCP protocol checks.
- [mcphound](https://github.com/Zwony/mcphound) tests MCP servers with several identities, without
  needing a REST API.

authzdrift fits when there is a REST API to compare with and no written policy.

## Development

```bash
pip install -e '.[dev]'
pytest -n auto && ruff check . && mypy
```

MIT licensed. To report a vulnerability in authzdrift itself, see [SECURITY.md](https://github.com/hiiamyash/authzdrift/blob/main/SECURITY.md).
