Verify the target project's current official vulnerability disclosure instructions before creating a submission.

Project: @@PROJECT@@
Repository: @@REPOSITORY@@
Existing cached policy (may be stale or incomplete):
@@POLICY@@

Inspect the project's current official SECURITY.md/security policy, reporting channel, and actual report submission form/template. Use official project/GitHub sources only. Record direct URLs and the exact required report fields, including attachment limits or whether attachments are accepted. A generic recommendation is not an official template. If the form or policy cannot be inspected, return BLOCKED with the missing source/field; do not assume.

Return JSON only:
{"policy":{"status":"VERIFIED|BLOCKED","checked_at":"ISO-8601","sources":["https://..."],"reporting_channel":{"status":"OPEN|CLOSED|UNVERIFIED","name":"...","url":"https://..."},"template_status":"VERIFIED_TEMPLATE|NO_TEMPLATE_PUBLISHED|UNVERIFIED","required_sections":["exact field/section names"],"required_content":["official requested content"],"attachments_supported":true,"evidence":[{"url":"https://...","claim":"..."}],"notes":"..."}}

Only use NO_TEMPLATE_PUBLISHED when official sources show the channel accepts a report without a fixed template. If the project does not accept reports, mark the channel CLOSED. Never mark a policy or template verified from a cached assumption.
