---
id: E-path-encoding
title: A grant and its upstream interpret different spellings of a path
stride: Elevation of privilege
likelihood: 1
impact: 3
status: resolved
control: ASVS V2 Validation and Business Logic
---

**Threat.** A broad allow rule with a narrower exclusion can admit an alternative URL spelling
that the upstream routes to the excluded resource.

**Today.** The broker requires unreserved characters to appear literally in the path. Remaining
percent escapes must have uppercase hex digits. It rejects malformed escapes, control bytes,
encoded separators and encoded percent signs before grant selection. The proxy forwards the
accepted path verbatim. Rules over query parameters still match the raw query string. [Path guard](../../src/Tiresias.Core/Policy/GrantSelector.cs)
