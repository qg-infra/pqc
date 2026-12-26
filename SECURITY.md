# Security policy

Please report security problems privately, not in a public issue.

- Use GitHub's **Report a vulnerability** button on the Security tab of this repository.

We aim to reply within 3 working days and to agree a disclosure date with you. Include the version, the language
(Go, Node.js or Python), and the smallest example that shows the problem.

## Scope

The libraries in this repository: key generation, encapsulation, HPKE sealing, ML-DSA signatures, the key and envelope
formats, and the crypto-agility client. The underlying primitives come from Go's standard library,
[@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) and [pyca/cryptography](https://github.com/pyca/cryptography);
please report problems in those to their own projects.
