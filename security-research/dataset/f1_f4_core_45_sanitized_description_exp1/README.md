# Sanitized-description experiment input

A one-run experiment on the 32 source-available cases. Detector inputs add each case's `sanitized_description` to the original source input. Full advisory text, ground-truth labels, families, expected locations, and finding reports are not included.

The native engine groups rows by repository revision, so descriptions for the same version are supplied together as untrusted context for each selected constraint. It runs F1 and F4, five rounds each, with `gpt-6-luna`. Exact source exports and image/local execution mapping come from the original 45-case source manifest.
