# AHEM — Automated Harness Expansion Methodology

<table>
<tr>
<td width="60%">

Kudu Dynamics LLC uses AI to evaluate existing fuzz coverage in **OSS‑Fuzz** projects, and employs agentic AI to generate **new fuzz harnesses** that deliberately target **previously unfuzzed, attacker‑controlled entry points** (e.g., file/stream parsers). This pipeline produces new harnesses and corresponding **crash‑inducing inputs** that surface security‑relevant defects.

</td>
<td width="40%" align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo_white.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo_black.png">
  <img src="assets/logo_white.png" alt="Kudu Logo" width="300">
</picture>

</td>
</tr>
</table>

## Impact at a Glance

* 🧪 **27 crash‑inducing inputs auto‑produced** across multiple OSS‑Fuzz projects
* ✅ **18 validated bugs** after human triage (**\~67%** of auto‑produced crashes)
* 🧹 **100+ false positives crashes auto‑filtered** by our AI crash‑analysis agent
* 🧵 **New high‑value harnesses**: focus on top‑level parsers and public APIs that consume untrusted data

---

Through these techniques we were able to produce **new harnesses** as well as **corresponding crashing fuzzer inputs**. Each auto‑produced crash is summarized below.

# Automatically Produced Crashes

| Bug Type                             | CWE     | Repo Count |
|--------------------------------------|---------|------------|
| Uncontrolled memory allocation (DoS) | CWE-770 | 12         |
| Heap buffer overflow                 | CWE-122 | 4          |
| Off-by-one heap buffer overflow      | CWE-193 | 3          |
| Null pointer dereference             | CWE-476 | 2          |
| Out-of-bounds string replacement     | CWE-787 | 1          |
| Performance hang                     | CWE-834 | 1          |
| Infinite loop (DoS)                  | CWE-835 | 1          |
| Double-free                          | CWE-415 | 1          |
| Uninitialized memory read            | CWE-908 | 1          |
| Stack buffer underflow               | CWE-124 | 1          |

From these crashes, human engineers performed triage and validation to produce a set of **legitimate bugs**. The validated set is shown below.

# Validated Bugs

| Bug Type                             | CWE     | Repo Count |
|--------------------------------------|---------|------------|
| Uncontrolled memory allocation (DoS) | CWE-770 | 8          |
| Off-by-one heap buffer overflow      | CWE-193 | 3          |
| Heap buffer overflow                 | CWE-122 | 2          |
| Infinite loop (DoS)                  | CWE-835 | 1          |
| Null pointer dereference             | CWE-476 | 1          |
| Stack buffer underflow               | CWE-124 | 1          |
| Double-free                          | CWE-415 | 1          |
| Uninitialized memory read            | CWE-908 | 1          |

---
<!-- Embedded chart (SVG with PNG fallback). Left-aligned -->
<p>
  <picture>
    <source type="image/svg+xml" srcset="assets/validated_bugs.png">
    <img src="assets/validated_bugs.png" alt="Validated Bugs by Category (n=18)" width="600">
  </picture>
  <br><sub>Figure: Validated bugs by category (n=18).</sub>
</p>

---

## False Positives & Quality Control

We encountered **>100 raw false positives** (e.g., harness errors, misuse of library APIs, or practically unreachable conditions). These were **automatically triaged** by an AI crash‑analysis agent and **excluded** from the *Automatically Produced Crashes* table. The remaining items were then **manually triaged** to produce the *Validated Bugs* table above.

**How we mitigate false positives (two layers):**

1. **Ex‑ante safeguards in the harness‑generator prompt**
   The generator is instructed to:

   * Target **public/documented APIs** and **high‑level parsers** that ingest attacker‑controlled inputs.
   * **Mirror canonical initialization** and teardown patterns from project examples.
   * **Honor documented preconditions** (sizes, flags, state); avoid undefined behavior and unrealistic call sequences.
   * Prefer **file/stream entry points** and add a small, meaningful seed corpus.
   * Compile with sanitizers and ensure resource hygiene (close files, free objects).

2. **Ex‑post AI crash analysis (automatic triage)**
   For each crash, the agent:

   * Parses sanitizer logs and **attributes the fault** to project/library vs. harness code.
   * Detects **harness anti‑patterns** (calling private/internal functions, skipping required init, invalid lifetimes, wrong buffer sizes/flags).
   * Labels likely non‑bugs as false-positives and filters them out.
   * Produces `crash_analysis.md` with root cause, impact, and patch guidance for retained findings.

This two‑stage process yields a **high‑signal set** of auto‑produced crashes (first table), which then undergo **human validation** (second table) to confirm exploitability and practical relevance.

---

## Why This Matters

**Higher‑value coverage, faster signal, less human toil.**  
Our pipeline deliberately moves fuzzing **up the stack** to *attacker‑controlled parsers* that real systems expose (files/streams).

**What changes in practice**

- **Closes unfuzzed, high‑risk paths.** The model consistently prioritizes *top‑level parsing entry points* where malformed, attacker‑supplied bytes land first—precisely where DoS and memory‑safety bugs concentrate.
- **Displaces front‑end manual work.** The LLM chooses a target, writes a harness, fixes build issues (“build‑until‑green”), seeds a corpus, and runs; humans skip enumerating/ ranking entry points and drafting the first harness.
- **Cuts triage noise by ~80%.** An AI crash‑analysis agent **auto‑filters the majority of false positives** (harness errors, API misuse, unreachable paths) down to a manageable set of promising auto‑produced crashes, so engineers focus on **higher‑signal** review; from there we validated **18** real bugs.
- **Delivers maintainer‑ready artifacts.** Every kept finding ships with `crash_info.md` (repro + logs) and `crash_analysis.md` (root cause, impact, patch guidance). This includes a drop‑in harness that maintainers can adopt to **retain coverage gains**.
- **Shows model intentionality.** The LevelDB run demonstrates a learned bias toward complex, input‑driven parsers—**a security‑relevant inductive prior**—that surfaces real bugs quickly even without coverage or AST guidance.

**Bottom line:** We convert unfuzzed parsing code into **repeatable harnesses**, turn minutes of fuzzing into **actionable crashes**, and reduce the human review set from **100+ raw events → 27** high‑signal crashes → **18** validated bugs—with artifacts maintainers can use immediately.
