# Compliance mapping

How Kagi lines up with the post-quantum requirements customers are being
asked about. **Yes** means Kagi does it today. **Partial** means it helps
but you or another product must do the rest. **No** means Kagi does not
meet it. Nothing here is legal advice, and using Kagi does not by itself
make an organisation compliant with anything.

Last checked: 6 December 2026. Regulations change, so check the sources
below before relying on a row.

## Standards

| Requirement | Status | Detail |
|---|---|---|
| FIPS 203 ML-KEM | **Yes** (algorithm) | ML-KEM-768 and ML-KEM-1024 via RustCrypto `ml-kem` and pyca/cryptography. Official vectors pass. |
| FIPS 204 ML-DSA | **Yes** (algorithm) | ML-DSA-65 (Rust and Python) and ML-DSA-87 (Python), inside RFC 10073 composites. External μ is supported for remote signers. |
| RFC 9180 HPKE | **Yes** | Base mode, with PQ KEMs per draft-ietf-hpke-pq. |
| RFC 10073 composite ML-DSA | **Yes** | ML-DSA-65 + Ed25519 (Rust and Python), ML-DSA-87 + Ed448 (Python). |
| FIPS 140-3 validated module | **No** | See [fips.md](fips.md) for the boundary design and the gaps. Use a validated HSM or KMS through `kagi::provider` if you need validation today. |
| NIST SP 800-227 hybrid KEM guidance | **Partial** | SHA3-256 combiners that bind the classical ciphertext and public key, as SP 800-227 section 4.6 encourages. Whether they count as approved combiners in a validated module is for a lab to decide. |

## Government timelines

| Requirement | Status | Detail |
|---|---|---|
| **NIST IR 8547** (final, 27 Oct 2026): RSA, ECDSA, EdDSA and ECDH deprecated after 2030 and disallowed after 2035 | **Yes** for data Kagi protects | Every Kagi KEM and signature includes ML-KEM or ML-DSA. The classical halves are part of a hybrid, which IR 8547 allows when one component is approved. |
| **NSA CNSA 2.0** (US national security systems): ML-KEM-1024 and ML-DSA-87 only; exclusive use from 2030 to 2033 by category | **Partial** | Level 5 includes ML-KEM-1024, and the `cnsa2-transition` profile enforces it. It pairs ML-KEM-1024 with P-384 as a transition hybrid, so confirm with your accreditor that a hybrid is acceptable for your system. **Signatures do not:** the Rust crate's composite uses ML-DSA-65, and CNSA 2.0 requires ML-DSA-87. The `cnsa2-transition` profile refuses to sign for that reason. Software and firmware signing under CNSA 2.0 should use ML-DSA-87, or LMS/XMSS. CNSA 2.0 also expects validated modules (see FIPS above). |
| **EU coordinated PQC roadmap** (23 June 2025): start by end 2026, high-risk use cases by end 2030, as much as feasible by 2035 | **Yes** for the algorithms | Hybrid, standard constructions, crypto-agile suite IDs. The CBOM output (`kagi inspect --cbom`) helps with the inventory step. |

## Financial regulators in our markets

| Requirement | Status | Detail |
|---|---|---|
| **Saudi Arabia, SAMA circular (27 Aug 2026)** for banks, finance and payment companies: identify and classify encryption use by end 2026; risk assessment and action plans by end of March 2027 | **Partial** | Kagi gives you quantum-safe encryption and signatures for the systems you migrate and a CycloneDX CBOM for each key. Discovering encryption across your estate is outside Kagi; use a discovery tool or service. |
| **UAE National Encryption Policy (Nov 2025)** for government entities | **Partial** | No public PQC deadline for banks was found. Kagi supplies the algorithms; approval of products for government use is a separate national process that Kagi has not been through. |
| **Malaysia, BNM RMiT** (para 10.19 to 10.20): monitor quantum threats, migration roadmap, cryptography policy, annual algorithm review, inventory of cryptographic tools | **Partial** | Kagi's policy files and profiles can encode an algorithm policy, and the CBOM output feeds the inventory. The roadmap, review and governance are the institution's work. |
| **Malaysia, NACSA Directive No. 9** (in force 22 Sep 2025) for NCII entities: on notice, submit cryptographic inventory, SBOM, CBOM, risk register and migration timeline within three months | **Partial** | Kagi ships SBOMs for its own releases and CBOM entries for its keys. The organisation-wide inventory and timeline are yours. |
| **Malaysia, MySEAL AKSA 2.1 list** | **Partial** | ML-KEM and ML-DSA are on the list. The hybrid constructions and Kagi itself are not certified under MySEAL. |

## What this means for a sales conversation

You can say Kagi:

* uses NIST's post-quantum standards in hybrid with classical algorithms,
  through IETF-standard constructions that pass official test vectors;
* produces crypto inventory (CBOM) entries and signed release SBOMs, which
  help with SAMA, RMiT and NACSA inventory requirements;
* enforces algorithm policy, including a Level 5 profile.

You cannot say Kagi is FIPS validated, CNSA 2.0 compliant for signatures,
independently audited, or certified by any national scheme. Each of those
needs a third party and is listed in [evals.md](evals.md#what-is-still-outstanding).

## Sources

* NIST IR 8547 final, summarised by the Cloud Security Alliance: <https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/>; document: <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
* NIST SP 800-227: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf>
* NSA CNSA 2.0 FAQ: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF> and the v2.1 update summary: <https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/>
* EU roadmap: <https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography>; milestones summarised at <https://postquantum.com/quantum-policies/eu-pqc-roadmap/>
* SAMA and UAE: <https://middleeastexplained.substack.com/p/the-gulfs-quantum-deadline-has-no> (secondary source; read the SAMA Rulebook circular itself before relying on dates)
* Malaysia (RMiT, NACSA Directive No. 9, MySEAL): <https://pqc-security.org/countries/malaysia> (secondary source; read the BNM and NACSA documents)
