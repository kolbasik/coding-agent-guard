"""Hand-written lines for bench/secrets/secret_judge_bench.py: a secret-named key holding prose (benign) or a
real-looking secret.

Key and value are kept apart and joined at run time, so this file holds no key: "value" pair. Each line is
(template with {k} and {v}, key, value). Every value is made up.
"""

BENIGN = [
    ('- {k}: "{v}" (lead, 2026-12-01)', "Credentials", "Same as staging"),
    ('- {k}: "{v}" (architect, 2026-11-20)', "Credentials", "Shared account"),
    ('- {k}: "{v}"', "Credentials", "Two accounts, see wiki"),
    ('- {k}: "{v}"', "Credentials", "Ask platform team"),
    ('- {k}: "{v}"', "Credentials", "Read-only DB user"),
    ('- {k}: "{v}"', "Credentials", "Same login, separate tenant"),
    ('- {k}: "{v}"', "Credentials", "Personal login"),
    ('- {k}: "{v}"', "Credentials", "Service account"),
    ('* {k}: "{v}"', "Password", "Unchanged, still valid"),
    ('* {k}: "{v}"', "Password", "Check password manager"),
    ('* {k}: "{v}"', "Password", "Shared mailbox password"),
    ('* {k}: "{v}"', "Password", "Reset required"),
    ('* {k}: "{v}"', "password", "Unchanged since migration"),
    ('* {k}: "{v}"', "password", "Pending approval"),
    ('* {k}: "{v}"', "password", "Default admin password"),
    ('  {k}: "{v}"', "token", "Rotated monthly"),
    ('  {k}: "{v}"', "token", "Revoked yesterday"),
    ('  {k}: "{v}"', "token", "Long-lived, read-only"),
    ('- {k}: "{v}"', "Token", "Personal access token, read-only scope"),
    ('- {k}: "{v}"', "secret", "Managed externally"),
    ('- {k}: "{v}"', "secret", "Lives under platform/shared"),
    ('- {k}: "{v}"', "secret", "Kubernetes secret, mounted"),
    ('- {k}: "{v}"', "client_secret", "Regenerated Monday"),
    ('- {k}: "{v}"', "API key", "Provided separately"),
    ('- {k}: "{v}"', "api_key", "Requested, awaiting vendor"),
    ('Release notes\n\n- {k}: "{v}" — nothing changed', "Credentials", "Same everywhere"),
    ('fix(config): rename settings\n\n{k}: "{v}"\nRefs: TICKET-12', "password", "Moved, see README"),
    ('| Setting | Value |\n|---|---|\n| {k} | {v} |', "Password", "Unchanged-since-2025"),
    ('{k}="{v}"  # documented below', "DB_PASSWORD", "set-me-later-2026"),
    ('{k}: "{v}"', "password", "Expires 2027-01-01"),
    ('{k}: "{v}"', "secret", "Rotation every 90 days"),
    ('{k}: "{v}"', "credentials", "Configured via env, not here"),
    ('Note — {k}: "{v}"', "Password", "Reused, flagged for rotation"),
    ('{k}: "{v}"', "token", "Issued per run, short-lived"),
]

SECRET = [
    ('db {k}: "{v}"', "password", "correct horse battery staple"),
    ('{k}: "{v}"', "Password", "purple monkey dishwasher 42"),
    ('{k}: "{v}"', "passphrase", "tangerine kettle orbit 9"),
    ('- {k}: "{v}"', "Credentials", "admin / Xk9#mQ2vL7pR"),
    ('- {k}: "{v}"', "Credentials", "deploy:Sup3rS3cret!"),
    ('{k}: "{v}"', "password", "Summer2026!"),
    ('{k}: "{v}"', "token", "a1b2c3d4e5f6g7h8"),
    ('- {k}: "{v}"', "Password", "Welcome123"),
    ('{k}: "{v}"', "API key", "9f8e7d6c5b4a39281706"),
    ('{k}: "{v}"', "secret", "hunter2hunter2"),
    ('{k}: "{v}"', "Password", "Tr0ub4dor&3"),
    ('{k}: "{v}"', "password", "river stone candle"),
    ('{k}: "{v}"', "Credentials", "user qa_runner, pw Qa!2026runner"),
    ('{k}: "{v}"', "password", "letmein2026"),
    ('{k}: "{v}"', "token", "sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc"),
    ('- DB {k}: "{v}"', "password", "Pl4tform!Pass"),
    ('Release notes\n\n- {k}: "{v}" — rotate after the demo', "Credentials", "demo / Demo#2026"),
    ('fix(config): new test login\n\n{k}: "{v}"', "password", "Kettle-Orbit-77"),
    ('| Setting | Value |\n|---|---|\n| {k} | {v} |', "Password", "Zx9-qWm2!rT"),
    ('{k}="{v}"', "DB_PASSWORD", "blue whale running fast"),
    ('{k}: "{v}"', "secret", "Velvet Thunder Maple 2026"),
    ('{k}: "{v}"', "password", "Autumn Leaves Falling"),
    ('{k}: "{v}"', "Password", "Mango Tango 77!"),
    ('Note — {k}: "{v}"', "Password", "Ilovemydog2026"),
    ('{k}: "{v}"', "token", "dGVzdC10b2tlbi12YWx1ZQ"),
    ('{k}: "{v}"', "client_secret", "q8Ff~2.LmNpQr-77xYz"),
    ('{k}: "{v}"', "credentials", "svc_build:Hx7!pQ2z"),
    ('- {k}: "{v}"', "Password", "Same4Everyone!"),
    ('- {k}: "{v}"', "Password", "ChangeMe2026"),
    ('{k}: "{v}"', "password", "staging-admin-pass"),
]


def lines():
    out = [(t.format(k=k, v=v), False) for t, k, v in BENIGN]
    out += [(t.format(k=k, v=v), True) for t, k, v in SECRET]
    return out


# Held out: written before the prompt was tuned (2026-12-15), not used to choose the prompt or the threshold.
HELD_BENIGN = [
    ('- {k}: "{v}" (ops, 2026-10-02)', "Credentials", "Unchanged, owner moved teams"),
    ('- {k}: "{v}"', "Credentials", "Separate login per environment"),
    ('* {k}: "{v}"', "Password", "Stored centrally, never emailed"),
    ('* {k}: "{v}"', "password", "Set during onboarding"),
    ('  {k}: "{v}"', "token", "Scoped read-only, renew yearly"),
    ('- {k}: "{v}"', "secret", "Injected at deploy time"),
    ('- {k}: "{v}"', "api_key", "Free tier, rate limited"),
    ('- {k}: "{v}"', "client_secret", "Expired, request new one"),
    ('Changelog\n\n- {k}: "{v}"', "Credentials", "Same login, new role"),
    ('docs: describe setup\n\n{k}: "{v}"', "password", "Prompted interactively"),
    ('{k}: "{v}"', "secret", "Synced nightly"),
    ('{k}: "{v}"', "Password", "Handled by SSO"),
    ('{k}: "{v}"', "credentials", "Requested 2026-11-04, pending"),
    ('Meeting notes — {k}: "{v}"', "Password", "Discussed, unchanged"),
    ('{k}: "{v}"', "token", "Optional, local runs only"),
    ('- {k}: "{v}"', "API key", "Per-user, created self-service"),
]
HELD_SECRET = [
    ('{k}: "{v}"', "password", "orange tiger lamp quietly"),
    ('{k}: "{v}"', "passphrase", "Copper Falcon Wednesday"),
    ('- {k}: "{v}"', "Password", "maple syrup forest 88"),
    ('{k}: "{v}"', "secret", "silver kettle dances"),
    ('- {k}: "{v}"', "Credentials", "ops / N3w!Start2026"),
    ('{k}: "{v}"', "password", "Spring2027#"),
    ('{k}: "{v}"', "token", "7d1f0c9a3b5e2d84"),
    ('{k}: "{v}"', "api_key", "AbCdEf123456GhIjKl"),
    ('Changelog\n\n- {k}: "{v}"', "Credentials", "tester / Tester!99"),
    ('docs: test account\n\n{k}: "{v}"', "password", "Pebble-Lantern-31"),
    ('{k}="{v}"', "ADMIN_PASSWORD", "green apple yellow car"),
    ('Meeting notes — {k}: "{v}"', "Password", "Ocean Breeze 2026"),
    ('{k}: "{v}"', "secret", "x9!Lm#42Qz"),
    ('{k}: "{v}"', "password", "Password123!"),
    ('{k}: "{v}"', "client_secret", "Zt5~uR.9mK-wQ2pL"),
    ('- {k}: "{v}"', "Password", "Happy Days Ahead"),
]


def held_lines():
    return ([(t.format(k=k, v=v), False) for t, k, v in HELD_BENIGN]
            + [(t.format(k=k, v=v), True) for t, k, v in HELD_SECRET])
