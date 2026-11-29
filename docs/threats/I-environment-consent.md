---
id: I-environment-consent
title: Two applications hosted by the same executable share consent for sealed variables
stride: Information disclosure
likelihood: 1
impact: 3
status: resolved
control: ASVS V8 Authorization
---

**Threat.** Windows identifies the executable on the agent pipe. Multiple .NET applications can
run under that executable and supply the same working folder and variable names.

**Today.** The agent requires a fresh decision for every delivery of sealed configuration
variables. Both the tray and terminal identify the requested folder and offer one-time approval.
The configuration provider loads the variables once per process. [Configuration delivery](../environment-variables.md#net-configuration)
