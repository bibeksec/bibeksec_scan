# Threat model

- Input is untrusted text. It is parsed, never executed, and Terraform is not run.
- Terraform mode uses no network. AWS mode makes read-only calls with your credentials.
- The dashboard listens on localhost only and has no authentication.
- Reports contain file paths, resource names and matched values: treat them as internal.
- A very large or malicious file could exhaust memory or time.
- Missed detections are expected (see README limitations).
