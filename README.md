# agentgate

A one-file Python prototype (standard library only) that sits between an AI agent and its tools:

1. **Policy**: deterministic, default-deny rules per tool and parameter.
2. **Capability**: a signed, single-use, short-lived token bound to the exact tool and parameters.
3. **Execute**: the tool runs only with a matching, unused token.
4. **Reconcile**: a separate `observe()` function reads the real state before and after; the delta must equal the effect the authorization allows. Verdicts: `IN-BOUNDS`, `DIVERGENT`, `INDETERMINATE`.
5. **Audit**: SHA-256 hash chain; editing an entry breaks verification.

## Try it (no installs)

```
python3 agentgate.py --selftest   # 14 tests
python3 agentgate.py --demo       # injected-note scenario + hidden side effect + replay
python3 agentgate.py --demo-fs    # real files on disk: a tool with a hidden second write
python3 agentgate.py --bench      # overhead
```

Example (`--demo-fs`):

```
honest tool              -> IN-BOUNDS (observed effect equals authorized effect)
tool with hidden write   -> DIVERGENT (unauthorized new items: 1)
path traversal attempt   -> denied (name: does not match pattern)
```

Overhead measured here: about 0.03 ms per call for issue + verify + execute, in memory, no observer, no network. It excludes the tool itself and any observer's I/O.

## Observers included

- `fs_observer(root)`: files as (relative path, sha256). A modified file counts as removed + added, so it is `DIVERGENT` unless you meant it.
- `github_issues_observer(repo, token)`: issues of one repository (not PRs). Tested against a local fake API in the test suite; **not yet tested against the live GitHub API**.

## What it does not do (read this)

- Tokens use one shared HMAC secret. Whoever can verify can also mint. Use Ed25519 if they must be different parties.
- `observe()` only sees what it reads. Effects elsewhere (other repos, network calls, other files, logs) are invisible to it.
- If the agent can reach the tool directly, bypassing `Gate.execute`, nothing here stops it. Deployment must make the gate the only path.
- `run()` issues and executes in one call, so then the policy is the only authorization. For human approval, call `issue()` in the approver.
- Not an MCP wrapper yet. Not audited. A research prototype, not a production security product.

## Break it

Open an issue with a policy, a tool, or an `observe()` that fools it. Reproductions that show a bypass are the most useful contribution.


It has this already, do you want me to remove this? And paste the new one?
## Test output

Real output of `python3 agentgate.py --selftest`, run in GitHub Codespaces: 14 tests, all passing. See [selftest_output.txt](selftest_output.txt).

## Research background

- Paper 1 (Aug 2026): [From Semantic Decisions to Single-Use Execution Authorization: A Vulnerability-Driven Runtime Security Study of the SVP Kernel](https://doi.org/10.5281/zenodo.21954019)
- Paper 2 (Nov 2026): [Detecting Unlogged and Collateral Effects in AI Agent Workflows: A Read-Only State-Observation and Attribution Study](https://doi.org/10.5281/zenodo.24487440)

## Work with me

Available for a paid agent-effect audit: gokuljayaprakashnair@gmail.com
