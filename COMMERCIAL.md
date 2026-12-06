# Licensing Kagi

Kagi is **dual-licensed**.

## Free: GNU AGPL-3.0

You can use, study, modify and share Kagi under the
[GNU Affero General Public License v3.0](LICENSE). In short, if you
distribute Kagi, or software that includes it, or let users interact with
a modified version over a network, you must make the complete corresponding
source code of that software available under the AGPL-3.0.

This suits researchers, students, cryptanalysts, and open-source projects.

## Paid: commercial licence

If you cannot release your own source code under the AGPL-3.0, the copyright
holder (Mohammad Saad, trading as Kaname Security) offers a commercial
licence. It typically covers:

- use in closed-source products and internal or hosted services, without
  AGPL source-disclosure obligations;
- an agreed support and patch window;
- optional integration, migration and review services from Kaname.

Contact **hello@kanamesec.com** with your use case.

## Before you buy, or deploy at all

Kagi implements IETF/IRTF standards and passes their official test vectors in
Python and Rust, but it is **pre-release**: no third-party audit, no
side-channel evaluation, and not FIPS 140-3 validated. A commercial licence
changes the legal terms, **not** the security status. If you need a
FIPS-validated module today, use ML-KEM and ML-DSA from a validated provider
(for example OpenSSL 3.5+ with a validated FIPS provider, or your HSM vendor);
Kagi's suite IDs and wire formats are designed so you can move between them.
