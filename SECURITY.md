# Security policy

This is a lab/portfolio project. Do not deploy it to production. All testing must target isolated, explicitly
authorized, project-owned infrastructure; the project performs no scanning or exploitation of any system.

Report vulnerabilities privately to the repository owner. Include affected file, reproduction steps and impact.

Design and residual risks: docs/SECURITY_DESIGN.md, docs/THREAT_MODEL.md. Simulation tokens in backend/auth/rbac.py are
intentionally public and only accepted in the simulation profile.
