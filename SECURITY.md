# Security policy

KOPIA handles university credentials, upstream sessions and payments, so security reports are taken seriously.

## Reporting a vulnerability

Please do **not** open a public issue. Instead, report it privately:

- through GitHub's **Report a vulnerability** button on this repository's Security tab, or
- by email to [thesplatjov+kopia@gmail.com](mailto:thesplatjov+kopia@gmail.com?subject=KOPIA%20security%20report).

Include the affected component (`expo-app` or `campusnet-service`), steps to reproduce and the impact you expect. Do not include real credentials or other people's data; describe them instead.

You should get an acknowledgement within a few days. Please give us reasonable time to fix the issue before disclosing it.

## Scope

In scope: this repository's code and the official KOPIA deployment.

Out of scope: vulnerabilities in upstream services such as CampusNet, SECANDA, Moodle or Microsoft Teams. Report those to their operators. Do not test against other users' accounts or attempt real payments you are not authorised to make.

## Supported versions

Only the latest code on the default branch and the latest store builds receive security fixes.
