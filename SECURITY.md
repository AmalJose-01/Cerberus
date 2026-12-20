# Security

Please report a vulnerability in Cerberus through **Security > Report a vulnerability** on GitHub, not in a public issue.

These count as vulnerabilities:

- A scanned project makes Cerberus run a program, write a file, or read outside the project folder.
- A request reaches any host other than the one named, or a site whose ownership was not proven.
- A secret of a kind Cerberus recognises appears in a report, the audit log, or text sent to the Claude API.

A missed problem or a false alarm in a scanned project is an ordinary bug. Please open an issue.
