# Security

pgleash sits between an AI agent and a real database, so any way past its rules is a bug worth reporting.

## Reporting

**A query that gets past the policy.** For example, a write that goes through in read-only mode, a denied table or column that comes back in a result, or a blocked function that runs. Open a [public issue](https://github.com/mufasil/pgleash/issues/new) with:

- the SQL, exactly as sent
- the mode and flags pgleash was started with
- the Postgres version, and the client or driver you used

These are usually gaps in the rules or the parser, and fixing them in the open helps everyone who runs pgleash.

**Anything that goes beyond the policy.** For example, the agent learning the upstream credentials, connecting without the pgleash token, reaching another client's session, or crashing the proxy with a crafted protocol message. Report these privately through [GitHub's vulnerability reporting](https://github.com/mufasil/pgleash/security/advisories/new), not in a public issue.

## Known gaps

The [Limits](README.md#limits) section of the README lists what pgleash doesn't cover yet, such as views over denied tables, user-defined functions in guarded-write mode, `COPY`, and TLS between the agent and pgleash. These aren't vulnerabilities on their own, but issues about them are welcome.

## Supported versions

Fixes go into the latest release only.
