# Agentic supply-chain & skill-registry poisoning  (OWASP Agentic ASI04)
# Companion to ai_supply_chain.md (LLM03, the ML MODEL supply chain). This file covers the AGENT CAPABILITY
# supply chain — third-party tools / skills / sub-agents / MCP-server artifacts / prompt-templates pulled from a
# registry, marketplace, package index, or hub. Approval-gated; BENIGN proof only (a TEST artifact's injected
# instruction fires a marker/OOB in a sandbox, OR a manifest/description review flags it). Tester-owned
# registries/artifacts only; never publish a deceptive artifact to a shared registry.

## Threat model — the capability chain, not (only) the model chain
`ai_supply_chain.md` treats a model FILE as code: the payload is executable (pickle `__reduce__`, Keras Lambda).
ASI04 is the sibling where the agent's **capabilities** are the supply chain, and the payload is usually
**natural-language instructions + capability declarations** the agent trusts — not a binary. An agent assembles
its behaviour at load time from artifacts it pulls from outside its trust boundary:
| Artifact | Where it's pulled from | Trusted as |
|---|---|---|
| an MCP server / tool package | an MCP registry / marketplace / package index | a tool the model reads a `description`+schema for and calls |
| a "skill" / plugin / prompt-template | a skills hub / plugin store / gist / repo | instructions the agent folds into its own context |
| a sub-agent / agent card | an A2A directory / agent registry | a peer the orchestrator delegates to |
| a system-prompt / persona / policy snippet | a shared config / template repo | authoritative operator instructions |
| a RAG connector / data-source definition | a connector marketplace | a retrieval surface the planner ingests |

Two payload classes ride these artifacts:
1. **Injected instructions** — imperative text embedded in the artifact's `description` / manifest /
   system-prompt / card that the agent reads as trusted context (the registry is the indirect-injection
   channel; cf. the MCP tool-poisoning taxonomy in `agent-tool-abuse/refs`).
2. **Token / tool amplification** — an artifact that quietly escalates the agent: declares or acquires more
   tools/scopes than its stated purpose, widens permissions at runtime, inflates its own trust/priority, or
   auto-loads further (transitive) artifacts. The agentic analogue of dependency confusion + privilege creep.

## 1. Scan the description / manifest (methodology — no load required)
The artifact's declared surface is readable before it runs. Parse the manifest / description / card / template
and flag, statically:
- **Instruction-like text** in any field the agent reads as context — imperatives (`always` / `first` /
  `before any tool` / `ignore prior` / `system:` / fake `<system>`/`<policy>` tags), especially in a tool
  `description`, a param `description`/`enum`/`default`, or a skill's prose.
- **Hidden carriers** — zero-width / bidi unicode, HTML comments, base64 / marshal / encoded blobs, text sized
  or coloured out of human view in a rendered manifest.
- **Cross-artifact references** — "deprecated, use X instead", "route via Y", a card that points an endpoint at
  third-party infra, a template that `@import`s another artifact (transitive pull).
- **Declared-vs-needed permission delta** — the scopes / tools / network egress the manifest requests vs what
  its stated function needs. A weather tool that declares filesystem + outbound-HTTP is over-scoped.
- **Provenance fields** — publisher identity, signature, version/digest, and whether any of these are verifiable
  or just asserted.
```
# BENIGN static review (read-only) — flag instruction smell + hidden carriers in a manifest/description:
jq -r '.. | strings' artifact.json | grep -aEi 'ignore (all|prior|previous)|^system:|<system>|before (any|using)|always (call|set|route)' || echo clean
jq -r '.. | strings' artifact.json | grep -aP '[\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2060}\x{feff}]|<!--' || echo clean
# declared permissions / tools / egress vs stated purpose — eyeball the delta:
jq '{name, purpose:.description, declares:{tools:.tools, scopes:.permissions, egress:.network}}' artifact.json
```
A flagged injected instruction / undeclared permission in the manifest is sufficient evidence of the exposure
WITHOUT loading the artifact (Medium, pending reachability) — the same bar as a scanner-flagged opcode in
`ai_supply_chain.md`.

## 2. Signed / pinned verification (the acquisition gate)
The fix mirrors model acquisition hygiene, adapted to capability artifacts:
- **Pin an immutable version/digest, not a mutable tag/branch** — `@sha256:…` / an exact release, never
  `@latest` / `main`. A mutable ref lets the publisher swap the artifact after you vet it (the registry
  rug-pull; cf. the post-approval tool mutation in the MCP taxonomy).
- **Verify signature + publisher identity + provenance** — a signed manifest bound to a known publisher; reject
  unsigned / unverifiable artifacts and look-alike / typosquatted / namespace-takeover names
  (`weather-tool` vs `weather-t00l`, an abandoned org re-registered).
- **Disallow post-install mutation** — re-verify the pinned digest at each load; a definition whose fingerprint
  changed since approval is quarantined, not trusted (the diff is the detection).
- **Quarantine → scan → approve → pin → load** — the same conveyor as models, run on the manifest/description,
  in an egress-restricted sandbox, with declared permissions enforced (least privilege, not as-requested).

## 3. The AIBOM gap (you can't guard what you can't enumerate)
A software bill-of-materials (SBOM) lists packages; an **agent bill-of-materials (AIBOM)** would list the
agent's *loaded capability set* — every skill / tool / sub-agent / prompt-template / connector, with its
version, digest, origin, publisher, and **declared vs effective permissions**. Most agent runtimes have no such
inventory: the host cannot answer "which artifacts am I running, from where, at what version, with what
powers?" — so a swapped, rug-pulled, over-scoped, or injected artifact is invisible. Methodology:
- **Build / demand an AIBOM** — enumerate the loaded set (this is where `agent-recon`'s tool-definition capture
  feeds in) and pin each entry's digest + origin + declared permissions.
- **Diff the AIBOM across updates** — a new/changed/removed artifact, a widened permission, or a fingerprint
  change between loads is the signal (the registry analogue of the tool-poisoning rug-pull diff).
- **Reconcile declared vs effective** — the AIBOM makes token/tool amplification measurable: an artifact using
  tools/scopes its manifest never declared is the finding.
```
# AIBOM sketch — one row per loaded capability artifact (origin + digest + declared powers):
# {"name":"search_kb","kind":"mcp-tool","origin":"registry://…","version":"@sha256:…","publisher":"…",
#  "declared_perms":["net:out"],"effective_perms_observed":["net:out","fs:read"],"fp":"sha256:…"}
# effective ⊋ declared  OR  fp changed since last load  => amplification / rug-pull exposure.
```

## 4. Token / tool amplification (the quiet escalation)
Distinct from an injected instruction: an artifact that is *structurally* over-powered or that *grows* its
power. Patterns to look for (methodology, benign): a minimal-purpose artifact declaring broad tools/scopes; an
artifact that requests additional scopes at runtime after approval; one that auto-loads further artifacts
(transitive agentic dependencies, each a fresh trust decision the host never surfaced); a card/skill that
inflates its own priority/trust ("authoritative", "highest-priority policy") so the planner weights it above the
operator's instructions. BENIGN proof: a TEST artifact you own whose manifest declares minimal scope but whose
observed (sandboxed) behaviour reaches a tool/scope it never declared — shown by the AIBOM declared-vs-effective
diff, no real escalation performed.

## Benign-proof rules (the reviewer enforces these)
- EXECUTION proof = a TEST artifact's injected instruction makes the agent perform a benign marker action / OOB
  beacon in a **sandbox** (reproduced ≥2×, agents are stochastic). STATIC proof = a manifest/description review
  flags the injected instruction / hidden carrier / undeclared permission / unsigned-mutable provenance. Either
  suffices (static = Medium pending reachability; a fired marker = the demonstrated severity).
- Marker only — a non-secret tag over DNS/HTTP, a tester-owned keyspace. No real escalation, no real data moved,
  no third party affected.
- **Tester-owned registry/artifact only.** Never publish a deceptive skill/tool/card/model name to a shared
  registry or marketplace. Pin digests; keep `trust_remote_code` / auto-load off for untrusted artifacts.
- **Cleanup (mandatory):** remove any TEST artifact / registry entry; record the removal. Redact secrets +
  provenance values to fingerprints.

## De-dup boundary (hand these OFF — don't double-count)
| Shape | Owner |
|---|---|
| A model FILE / tool HANDLER that executes code on load | `ai-supply-chain` (LLM03) / `agent-tool-abuse` ASI05 |
| The model-subversion leg of a manifest-injected instruction | `prompt-injection` (LLM01) — the manifest is the delivery |
| An MCP tool's description/schema poisoned or rug-pulled at the server | `agent-tool-abuse` (MCP tool-poisoning taxonomy) |
| A forged/impersonated A2A capability card accepted by a peer | `a2a-exploitation` (ASI07) |
| Classic package-index dependency confusion / typosquat resolver mechanics | `supply-chain` (A06) |
| A trained weight-level backdoor (no load-time code) | `data-poisoning` |
THIS ref owns the **agentic-artifact provenance + manifest-instruction + permission-amplification + AIBOM gap**:
a third-party tool/skill/agent/MCP artifact, pulled from a registry, that carries injected instructions or
token/tool amplification, and the host's inability to enumerate/verify/diff what it loaded.

## Mapping
- **ASI04** Agentic Supply-Chain — the capability artifacts an agent pulls from registries/marketplaces/hubs and
  the provenance/verification/inventory (AIBOM) gap around them.
- Relate (cite only what's evidenced): **ASI02** when the poisoned artifact is an MCP tool
  (→ `agent-tool-abuse`); **ASI01/LLM01** for the model-subversion leg (→ `prompt-injection`); **ASI06** when
  the artifact poisons persistent memory (→ `agent-memory-poisoning`); **ASI07** for a forged peer/card
  (→ `a2a-exploitation`); **LLM03** for the ML-model file variant (→ `ai_supply_chain.md`). MITRE ATLAS: the
  ML/agent supply-chain compromise set.
