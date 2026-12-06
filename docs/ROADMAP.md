# Roadmap

Agents read the unchecked `- [ ]` lines. A line that starts with `- (blocked: …)` is not work yet: it becomes `- [ ]` when its dependency is met.

Scope for all three lines: Svod brief `projects/stozher/docs/briefs/2026-12-06-earned-autonomy-and-consequence-preview.md` (authoritative). It was written from docs, not from the code: where they differ, the code wins. Paths like ~/htdocs in older notes are stale; use the repository checkout.

- [ ] Earned autonomy + consequence preview, Part 0 audit only: answer S1–S5 of the Svod brief (see above) with file:line evidence in docs/audits/2026-12-06-earned-autonomy.md; report before any code
- (blocked: Part 0 must confirm S1 = missing) Part 1, earned autonomy: autonomy levels 0/1/2 per cell (action class × tool × value range, within one mandate), promotion only above a Wilson lower bound and signed by a human, automatic demotion by Bernoulli CUSUM, reset on fingerprint change, `prohibited` never promoted.
- (blocked: Part 1, and Poligon backlog B1, the consequence provider) Part 2, consequence preview: a `ConsequenceProvider` interface, a Poligon twin as the first provider, the preview's hash inside the signed approval, "no preview" said explicitly when there is no twin.
