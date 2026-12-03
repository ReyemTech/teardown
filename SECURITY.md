# Security policy

## Supported releases

Security fixes target the latest published `tech-teardown` release. Older
versions may not receive backports. Check the [changelog](CHANGELOG.md) and
[PyPI](https://pypi.org/project/tech-teardown/) for the current version.

## Report a vulnerability privately

Use [GitHub's private vulnerability reporting](https://github.com/ReyemTech/teardown/security/advisories/new)
for a vulnerability in Teardown itself. Include the affected version, impact,
minimal reproduction, and a proposed fix if you have one. If the private
reporting form is unavailable, open a public [contact request](https://github.com/ReyemTech/teardown/issues/new?template=private_contact.yml) asking for a private contact
channel without including vulnerability details. Please do not disclose the
issue publicly before coordinating with the maintainers.

Reports about a **site being scanned** belong to that site's operator or its
published disclosure channel. A Teardown finding is evidence for review, not
proof of exploitability. Do not send us third-party credentials, raw source
maps, or personal data from a target. Redact reproduction material and use a
synthetic fixture whenever possible.

Evidence bundles are private and may include public personal data. Keep the
report directory access restricted and inspect the manifest before sharing.
The archive omits bodies that match credential patterns and labels every
omission. Screenshots, PDFs and MHTML are captured only when the rendered DOM
passes the same conservative secret check. Sanitization can miss unfamiliar
secret formats; do not treat a bundle as safe for public release without review.

We will acknowledge a usable report, investigate its impact, and coordinate a
fix and disclosure with the reporter. We cannot promise a fixed response or
release deadline. Please avoid destructive testing, privacy violations, and
access beyond what is needed to demonstrate the issue.
