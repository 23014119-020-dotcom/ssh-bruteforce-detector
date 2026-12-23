# SSH attack report

Password logins read: 25. Alerts: 4.

## 1. Login succeeded right after an attack

- Severity: **critical**
- Time: 2026-12-23T20:50:14 to 2026-12-23T20:50:37
- From: `127.0.0.66`
- Account: `labadmin`
- Failed logins: 8
- MITRE ATT&CK: T1110 Brute Force, T1078 Valid Accounts
- What to do: Call the account owner. If it was not them: end the session, reset the password, and check what was run after the login.

## 2. Distributed attack: many addresses trying one account

- Severity: **high**
- Time: 2026-12-23T20:50:55 to 2026-12-23T20:51:12
- From: `127.0.0.101`, `127.0.0.102`, `127.0.0.103`, `127.0.0.104`, `127.0.0.105`, `127.0.0.106`
- Account: `ali`
- Failed logins: 6
- MITRE ATT&CK: T1110 Brute Force
- What to do: Blocking one address is not enough. Turn on SSH keys or MFA for the account.

## 3. Brute force: one address guessing one account

- Severity: **medium**
- Time: 2026-12-23T20:50:14 to 2026-12-23T20:50:35
- From: `127.0.0.66`
- Account: `labadmin`
- Failed logins: 8
- MITRE ATT&CK: T1110.001 Password Guessing
- What to do: Block the address and check that the account has a strong password.

## 4. Password spraying: one address trying many accounts

- Severity: **medium**
- Time: 2026-12-23T20:50:39 to 2026-12-23T20:50:52
- From: `127.0.0.77`
- Account: `admin`, `oracle`, `postgres`, `root`, `test`, `ubuntu`
- Failed logins: 6
- MITRE ATT&CK: T1110.003 Password Spraying
- What to do: Block the address and look for a later success on any of these accounts.
