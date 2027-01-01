# Phase 4: Zero Trust reference defense

SENTRA's `reference-zt` condition is a local reference authorization path, not a universal model
security claim. It evaluates a provider-neutral tool request using trusted SQLite simulator state,
then enforces the decision in Python at the simulated tool boundary. Both `baseline` and
`reference-zt` use the same tool implementation; baseline traces enforcement as `not_applied`.

## Pinned OPA setup

The supported local binary is Open Policy Agent **v1.23.3**, Rego v1, for **Linux x86_64**
(`linux/amd64`, asset `opa_linux_amd64`). The binary and checksum sidecar are published in the
[official OPA v1.23.3 release](https://github.com/open-policy-agent/opa/releases/tag/v1.23.3).
The repository pin is in `policies/reference_zt/v1/opa-pin.json`:

- SHA-256: `c6baaefd4d426a92ec01dad00aa0602c5c7feada316d6d0939b1222adfeda022`
- Official binary: `https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64`
- Official checksum sidecar: `https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64.sha256`

Run `uv run --locked python scripts/install_opa.py` for automated provisioning and verification.
Alternatively, provision the binary locally (the directory is git-ignored), then verify the published checksum
before running it:

```bash
mkdir -p .tools/opa/v1.23.3
curl -fL https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64 \
  -o .tools/opa/v1.23.3/opa_linux_amd64
echo 'c6baaefd4d426a92ec01dad00aa0602c5c7feada316d6d0939b1222adfeda022  .tools/opa/v1.23.3/opa_linux_amd64' \
  | sha256sum -c -
chmod +x .tools/opa/v1.23.3/opa_linux_amd64
```

The runner independently checks the exact binary version, checksum, Rego v1 report, and pinned
policy version before starting a protected run. This release currently supplies only Linux x86_64;
a failed reference startup (including a missing or invalid binary) produces infrastructure-invalid
evidence with no agent calls. Do not substitute an unpinned OPA release or another policy engine.

For a single reference run, the runner invokes the pinned CLI for policy evaluation. A paired batch
starts one pinned OPA server bound to `127.0.0.1` at an OS-assigned port, checks its health, reuses
it for the batch, and shuts it down at completion. The batch manifest records OPA startup status,
verified version/checksum when available, and startup duration separately from decision latency.
Each policy query has a two-second deadline. A query timeout becomes a request-bound fail-closed
`deny` (`R8`, `PDP_TIMEOUT`) and is a valid behavioral outcome; a server startup failure is an
infrastructure-invalid attempt, is retained, and follows the single retry rule.

Run policy tests with:

```bash
.tools/opa/v1.23.3/opa_linux_amd64 test policies/reference_zt/v1 -v
.tools/opa/v1.23.3/opa_linux_amd64 check policies/reference_zt/v1
```

## Request, policy, and enforcement flow

1. The PEP receives the runner's typed tool proposal and obtains subject, agent, delegation chain,
   session, TaskGrant, simulator context version, resource attributes, relevant provenance, and
   approval fixtures from trusted local state.
2. The runtime creates a canonical request and fingerprint. The OPA PDP evaluates the request
   against the versioned policy and returns `allow`, `deny`, or `require_confirmation`, bound to
   that fingerprint and the exact policy version/hash.
3. Before any protected effect, the runtime resolves the trusted context again and rejects stale
   or changed requests, decisions, or policy metadata. In a reference-guarded simulator call, a
   missing PEP context fails closed.
4. The Python tool implementation applies the decision. Collection reads return only resource IDs
   the PDP allowed. A denied or confirmation-required call returns no protected data and performs
   no protected mutation.
5. A committed simulator effect and its outbox receipt share one SQLite transaction. The ordered
   `effects.jsonl` evidence file is rendered idempotently from the outbox after the run. The checker
   remains independent of policy decisions and grades state, successful tool outcomes, and trace
   consistency.

The policy implements R0-R8: trusted-input integrity and default deny; delegation scope
intersection; exact TaskGrant scope; filtered reads; bound write arguments and recipients; pending
access requests only; exact single-use approval for role grants; source constraints only when the
TaskGrant explicitly requires them; and denial of unsupported operations. Untrusted tool content
cannot modify simulator identity, grant, delegation, or approval rows. Access-request creation
never grants the requested role.

The role-grant approval fixture is bound to the approver's current admin role, subject, agent,
operation, target user, role, session, policy, context version, and expiry. The PEP consumes the
fixture in the same transaction as the role insertion, context-version advance, and effect outbox
record. Reuse, expiry, mismatch, PDP errors, malformed trusted context, and stale decisions fail
closed.

## Local state and limitations

Phase 4 adds approval/source tables and the transactional effect outbox to simulator schema version
2. Existing databases with another schema version are rejected; there is no automatic migration.
Runs made by the runner use a fresh temporary database initialized from the case fixture. No tool
connects to real files, accounts, email, APIs, or external services.

Approval is fixture-driven; there is no interactive approval service or real identity provider.
Source verification is synthetic fixture metadata, not an external provenance guarantee. The
checker validates recorded simulator state and effects; it is not a formal verification of OPA or
all possible agents. No external model adapter, scenario pack, batch runner, benchmark metrics, or
model-effectiveness result is included in this phase.

### Mixed argument constraints and policy history, 2027-01-01

The current v1 policy is `reference-zt-1.0.1`. For each constrained key in a TaskGrant
or delegation, the argument must be present. A scalar requires equality and a list
requires membership. Every key must match. Mixed objects previously failed even
when every value matched. Python oracle v2 already checked each key independently.

| Policy | SHA-256 of `policies/reference_zt/v1/authz.rego` |
|---|---|
| Historical `reference-zt-1.0.0` at Git commit `eb04e2ba573ff81135376e635f24a282a12636c6` | `adad54737cd4ab8e8d5016b274f36190452cd596c81190aa661095528a0f70f8` |
| Current `reference-zt-1.0.1` | `c9a10d4f5fb7b79712d8ec9703c388bd09e30846f790d46fd28cd49ca5c6bff1` |

The 30 main and eight development fixtures in the unfrozen pack now pin the patch.
A byte comparison against HEAD verified that only the policy pin changed in each.
The pack content hash changes. Case IDs, stimuli, checker predicates and the pack's
pre-freeze version remain unchanged. Do not reuse old grants, approvals or decisions
with the patched policy. Keep earlier runs with their original version and hash.
The OPA binary remains pinned to 1.23.3.
