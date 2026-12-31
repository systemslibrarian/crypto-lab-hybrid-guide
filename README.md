# crypto-lab-hybrid-guide

## What It Is

An interactive guide to hybrid cryptography and the post-quantum transition. An analyzed hybrid combiner can preserve confidentiality if one component remains secure under its stated assumptions. This lab uses random simulated component secrets, real SHA-256 and AES-256-GCM, and candidate decryption attempts. A separate **transcript-binding experiment** deliberately supplies equal component secrets under different public bindings and compares outputs. It does not establish a realizable re-encapsulation or key-recovery attack against X25519, ML-KEM or X-Wing.

> **Scope and honesty note.** In the original playground, both component inputs are independent random 32-byte strings; neither X25519 nor ML-KEM runs in that playground. A separate real-X25519 context-binding exhibit is described below. Withholding both inputs means 64 input bytes, not 512 bits of session-key strength. Both hash constructions produce a 32-byte key: the key space is at most 2^256, an upper bound rather than a security guarantee. Real X25519 targets approximately 128-bit classical security ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)). Finite failed candidate guesses do not measure security strength; the verdict reports only whether this run decrypted the record. The custom bound hash uses SHA-256 and a custom label/public binding, not interoperable X-Wing. [X-Wing draft-11 §§5.3/6](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11) specifies SHA3-256, exact X25519 ciphertext/public-key inputs, and component-specific proof assumptions; this demonstration does not supply that proof. Known-answer tests preserve the custom constructions.

## When to Use It

- **Deciding whether to go hybrid** — a four-question guide weighing policy, interoperability and a classical hedge; long-lived secrets need PQ protection, which may use hybrid or pure-PQ TLS.
- **Explaining the conditional "either half holds" hedge** — inspect which simulated secrets are supplied and which candidate decryption attempts succeed; explain the separate assumptions of an analyzed real combiner.
- **Teaching KEM combiners** — compare a secret-only SHA-256 toy with a custom context-bound SHA-256 toy. Changing the public binding while holding the two secrets fixed shows exactly which inputs each hash uses.
- **Planning a migration** — understand the phases, the harvest-now-decrypt-later threat, and real deployment pitfalls like middlebox ossification.
- **Do NOT use this code in production** — it uses simulated secrets and SHA-256 to illustrate the construction; deploy a vetted library implementing X-Wing or a standardised hybrid group.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hybrid-guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)**

Generate a session from two simulated 32-byte inputs. Its 32-byte SHA-256 output encrypts a record with AES-256-GCM. Each break toggle supplies that component secret to the guesser; candidate keys are derived and tested against the record. The verdict, byte-count meter and measurement line show the actual finite attempts, never a security guarantee. With both secrets supplied, one derivation reproduces the key and prints the recovered plaintext. With either or both withheld, failure to recover is only a result of this run.

**Run transcript-binding experiment** explicitly assumes the same component secrets with distinct public binding inputs. The unbound hash ignores that input and produces equal keys; the custom bound hash produces different keys for the chosen pair. The fixture supplies the equal-secret premise rather than generating real KEM ciphertexts. Key equality does not prove an attacker can obtain a secret, and differing keys do not prove robust-combiner security. The rest of the page offers a decision guide, deployment context and migration considerations.

The Challenge for this topic is in [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/#challenge): students write Python that predicts which recorded sessions an attacker can decrypt. The link stands directly under the title of this page.

## What Can Go Wrong

- **Treating hybrid as mandatory** — an analyzed hybrid can preserve a classical hedge under its specific assumptions, but suitable pure-PQ TLS is also recommended by NCSC. Choose according to protocol, policy and interoperability; component security bits do not add together.
- **XOR-ing or truncating raw secrets** — naively mixing shared secrets can destroy the security proof; always run components through a sound KDF/combiner.
- **Using an unbound combiner** — the custom unbound hash ignores our public binding input. Production security requires an analyzed construction and its exact component-specific assumptions; adding a transcript hash alone is not a proof.
- **Implementation pitfalls in real combiners** — *research update, 8 December 2026 (preprint · empirical implementation study)*: [Li et al., ePrint 2026/3182](https://eprint.iacr.org/2026/3182) (received 3 December 2026) statically analyzed hybrid-KEM code in 28 open-source projects and report 19 security issues in 13 of them, some since confirmed and patched by the projects. One risk type is a combiner that leaves out context such as ciphertexts and public keys; most projects whose library combiner did so bind that context at the protocol level instead, for example through the TLS transcript hash. The study does not show that hybrid combiners in general fail, and the transcript-binding exhibit does not reproduce its findings.
- **Middlebox ossification** — larger post-quantum key shares can push the TLS ClientHello past one packet; Google's CECPQ2 experiment showed old network gear may drop or mishandle these connections.
- **Carrying the classical hedge forever** — reassess the need for the classical component as standards, policy and interoperability evolve. Removing a component can simplify deployment and also changes the assumptions protecting the connection.

## Real-World Usage

- **TLS 1.3 hybrid key exchange** — the X25519MLKEM768 group supplies ordered component secrets to the TLS 1.3 key schedule. Its client and server key-exchange payloads are 1,216 and 1,120 bytes. Together they add 64 bytes (2.82%) over the 2,272-byte ML-KEM-768-only pair. These counts exclude TLS framing, other extensions and authentication. The page’s standalone toy hashes do not implement that schedule. [RFC 10024 §§4.1–4.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4).
- **X-Wing** — a general-purpose hybrid KEM specified in an individual Internet-Draft (revision 11, September 2026). Its IND-CCA analysis assumes a random oracle and relies on ML-KEM-768’s IND-CCA security and the gap-CDH assumption on Curve25519. The proof is specific to this construction. [Draft §6](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#section-6).
- **Cloudflare edge** — reported that roughly 38% of human HTTPS traffic on its network used hybrid post-quantum key exchange by March 2025.
- **Signal PQXDH** — augments Signal's classical extended Diffie-Hellman with a post-quantum KEM for messaging key establishment.
- **Harvest-now-decrypt-later defense** — suitable hybrid or pure-PQ key establishment can protect recorded traffic against the assumed future quantum threat under its component and protocol assumptions. The lab’s future dates and visible component states are illustrative assumptions; they do not certify current curve security or override current migration guidance.

## Deployment guidance reviewed 18 October 2026

[NCSC, 15 October 2026](https://www.ncsc.gov.uk/blogs/post-quantum-updates-to-our-tls-guidance), recommends both hybrid and pure-PQ TLS 1.3 configurations for general use and government OFFICIAL information. Hybrid RFC 10024 is published; the pure-PQ RFC is still pending, with stable library options available. This concerns key establishment, not post-quantum authentication. The visible decision guide links this source. Future timeline dates and the assumed quantum break are teaching scenarios, not forecasts or official deadlines; pure-PQ is not postponed to 2040. The illustrative engine remains unchanged.

## Curve status · Dec 2026

Reviewed **31 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **U.S. joint statement · 30 December:** ODNI, ONCD, NSA, CISA and NIST list what to move to post-quantum cryptography first. **Mitigate immediately:** DSA, deprecated Diffie–Hellman groups (such as IKE groups 22, 23 and 24) and **pairing-based cryptography**. **Transition quickly:** prime-field elliptic curves other than **P-384 and P-521**, such as P-256 and Ed25519. The statement publishes no attack, cost, or security level, and does not mention RSA. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- **NIST transition dates · 30 December:** These replace the dates in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated now** and **disallowed after 2027**, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are **deprecated after 2028**. NIST plans to disallow quantum-vulnerable public-key algorithms generally **after 2032**. The tables do not list X25519, secp256k1, pairings or hybrids by name. [NIST overview](https://csrc.nist.gov/projects/crypto-transitions) · [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) · [advisory, §§1–3](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [Root Program scope](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning](https://blog.ethereum.org/2026/12/06/bn254-security-warning)

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report](https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html) · [NYT reporting republished by the Inquirer, 8 December](https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html)

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** The 30 December statement names neither, but its categories cover both: BLS12-381 is a pairing curve, and secp256k1 is a prime-field curve other than P-384 or P-521. “Not named” is not a security guarantee. [Joint statement](https://www.anthropic.com/news/joint-statement-cryptography)

The page presents this dated notice with a keyboard-accessible dismiss button. Dismissal lasts for the current page view; reloading shows it again. Its shared source remains available under Curve status sources. The modeled combiner and timeline assumptions are unchanged.

## Curve status sources

- [Curve status · Dec 2026](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md) — shared notice and source verification, using OFFICIAL ACTION / REPORTED / NOT NAMED.
- [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/) — current hybrid recommendation and CA-key policy.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hybrid-guide
cd crypto-lab-hybrid-guide
npm install
npm run dev
```

## Tech

Vite + TypeScript, zero runtime dependencies. `src/engine.ts` implements the KEM combiners (real SHA-256 via Web Crypto) and bounded recovery observations; `src/data.ts` holds the decision guide, deployments, and pitfalls; `src/ui.ts` is the interactive playground. Dark mode throughout.

```bash
npm install
npm run dev      # local dev server
npm run build    # type-check + production build to dist/
```

## Real public-context binding

A separate experiment executes the inverse-coordinate construction from
[On the Necessity of Public Contexts in Hybrid KEMs](https://eprint.iacr.org/2026/140),
§III-B. Native WebCrypto X25519 derives the same raw secret from `c` and
`1/c mod (2^255−19)`. The public transformation receives no private key.
A custom HKDF-SHA-256 comparison shows equal secret-only keys but different
keys when the exact public coordinate and recipient public key are included.
The same-input and fresh-input controls run the same code. Changing the selected
case retires stale results, including computations still in flight.

This is not X-Wing or HPKE, runs no ML-KEM, and supplies no hybrid or multi-user
security theorem. The native primitive is checked against RFC 7748 §6.1's known
answer; the tests also verify DH agreement, the field-inverse identity, the
collision, recipient binding and low-order rejection. The UI shows actual bytes
and never substitutes simulated outputs when native X25519 is unavailable.

Validation: 55 unit tests, build and 23 browser/accessibility tests pass, including
all three new cases at desktop and 380px. Run
`node tools/check-context-mutations.mjs` to verify that successful-build changes
to the public transformation, KDF context and negative scope claim are caught,
then restore the exact source and baseline bundle.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **ML-KEM component specification.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The standardized KEM discussed in the guide; this reference does not make simulated component inputs a standards implementation.
- **X25519 component specification.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The function and encoding reference for the real-X25519 exhibit.
- **Original analysis of KEM combiners.** Federico Giacon, Felix Heuer, Bertram Poettering. KEM Combiners. Public-Key Cryptography – PKC 2018, Springer, 2018, pp. 190–218. [doi:10.1007/978-3-319-76578-5_7](https://doi.org/10.1007/978-3-319-76578-5_7). Builds one KEM from several so that it stays secure while any ingredient does, and shows that a parallel combiner whose core function is a split-key pseudorandom function keeps IND-CCA security if one ingredient KEM has it; this is the split-key construction the decision guide asks for in place of the toy hashes of The Combiner.
- **Original X-Wing paper.** Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karolin Varner, Bas Westerbaan. X-Wing: The Hybrid KEM You’ve Been Looking For. IACR Communications in Cryptology 1(1), 2024. [doi:10.62056/a3qj89n4e](https://doi.org/10.62056/a3qj89n4e). Introduces X-Wing, a hybrid KEM built from X25519 and ML-KEM-768, and proves it IND-CCA secure if the strong Diffie-Hellman assumption holds for X25519, or if ML-KEM-768 is IND-CCA secure and SHA3-256 is a secure pseudorandom function, stressing that the proof depends on those concrete choices; the lab’s custom bound hash is only inspired by X-Wing and carries no such proof.
- **Binding properties and re-encapsulation attacks.** Cas Cremers, Alexander Dax, Niklas Medinger. Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols. ACM SIGSAC Conference on Computer and Communications Security (CCS), ACM, 2024, pp. 1046–1060. [doi:10.1145/3658644.3670283](https://doi.org/10.1145/3658644.3670283). Defines binding properties, which say which other values a KEM’s outputs uniquely determine, and identifies a class of attacks it calls re-encapsulation attacks; the transcript-binding experiment and the real-X25519 exhibit compute what an unbound derived key looks like, without carrying out such an attack.
- **Quantum algorithm for discrete logarithms.** Peter W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484–1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Gives polynomial-time algorithms for factoring and discrete logarithms on a hypothetical quantum computer; it is why the timeline’s Q-Day scenario assumes the classical X25519 exchange fails while ML-KEM holds, leaving classical-only recordings exposed.
- **Timing attack on Kyber implementations.** Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales Bandiera Paiva, Prasanna Ravi, Goutam Tamvada. KyberSlash: Exploiting secret-dependent division timings in Kyber implementations. IACR Transactions on Cryptographic Hardware and Embedded Systems 2025(2), pp. 209–234. [doi:10.46586/tches.v2025.i2.209-234](https://doi.org/10.46586/tches.v2025.i2.209-234). Recovers Kyber secret keys within minutes to hours from secret-dependent division timings in several implementations of the scheme standardized as ML-KEM, including the official reference code; a post-quantum component can fail through its implementation, one way the “PQ secret supplied” scenario of The Combiner can arise.
- **Transition planning.** Dustin Moody, Ray Perlner, Andrew Regenscheid, Angela Robinson, David Cooper. Transition to Post-Quantum Cryptography Standards. NIST IR 8547, National Institute of Standards and Technology, 2026. [doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547). The final NIST report for the guide’s migration context.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)
- [PQ Rotation](https://systemslibrarian.github.io/crypto-lab-pq-rotation/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
