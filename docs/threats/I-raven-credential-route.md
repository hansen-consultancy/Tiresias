---
id: I-raven-credential-route
title: The HTTP proxy sends a RavenDB client private key as a header
stride: Information disclosure
likelihood: 1
impact: 4
status: resolved
control: ASVS V14 Data Protection
---

**Threat.** Sending the contents of a passwordless PFX in an HTTP header discloses its private
key to the upstream. A copy of that key can remain useful after the broker lease ends.

**Today.** The broker checks the selected credential's delivery mode before releasing it to the
proxy. RavenDB clients use the certificate through TLS. An incompatible request is refused
before an upstream connection is opened. [Broker authorization](../../src/Tiresias.Broker/BrokerState.cs)
