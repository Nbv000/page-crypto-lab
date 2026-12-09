# Ethics and scope

* This repository studies a *mechanism class*, not a product. No vendor is
  named; no sample of any protected software is included; nothing here
  circumvents shipping software.
* The motivating analysis was an independent, self-directed research
  project; no vendor authorized or endorses it.
* The toy protector (`veil/`) is original, synthetic code; the analyst
  tooling (`bypass/`) runs only against targets this repository
  generates — the model process or the native host process. The native
  layer (`native/`) uses real OS mechanisms (vectored exception
  handlers, page protection, cross-process reads) exclusively against
  that self-generated host; it never operates on third-party software.
* Reproducing the native-layer techniques against software you do not own
  — or whose terms you operate under — is your responsibility and your
  authorization's problem, not this repo's.
* Defender value is a first-class output: the warming pattern is itself
  detectable (anomalous protection churn, single-page fault storms from
  one thread, APC-shaped probes), and known-plaintext recovery is cheap
  to break by binding keystreams to build identity.
* Report vulnerabilities in real products to their owners.
