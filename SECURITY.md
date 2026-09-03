# Fork security policy (SnpsGroup/rundeck-oidc)

This repository is an unofficial fork. Vulnerabilities in the native OIDC extension
(`grails-rundeck-oidc/`), in the fork's five core composition points, in its CI or release
pipeline, or in its published artifacts must be reported privately to the fork code owners
(`@SnpsGroup/adaptive-external-developres`) through a GitHub private vulnerability report on
this repository, not to PagerDuty. Vulnerabilities in upstream Rundeck code follow the upstream
policy below; please report them upstream first and tell the fork owners so the fix can be
picked up.

Security properties the fork commits to:

- No credential, token, authorization code, cookie, state or nonce is committed, logged or
  embedded in artifacts; CI enforces this with Gitleaks and a test-log scanner.
- Release artifacts are built once per `adaptive-*` tag, checksummed, signed keyless with
  Sigstore, accompanied by CycloneDX/SPDX SBOMs and GitHub build provenance, and promoted only by
  digest. Verify an image with `cosign verify` against the `release-fork.yml` workflow identity
  of this repository.
- The threat model and its accepted risks are documented in
  `docs/security/native-oidc-threat-model.md`.

> ## Fork notice
>
> This repository is the unofficial `SnpsGroup/rundeck-oidc` fork. **Vulnerabilities in the
> native OIDC extension (`grails-rundeck-oidc/`) or in the fork's build and release pipeline
> must be reported privately to the SnpsGroup code owners
> (`@SnpsGroup/adaptive-external-developres`), not to PagerDuty.** Do not open a public issue
> and do not include credential material, tokens or session cookies in a report.
>
> Vulnerabilities in upstream Rundeck code follow the PagerDuty process below. If you are
> unsure which applies, report to the SnpsGroup code owners first.
>
> Security-relevant references: [threat model](docs/security/native-oidc-threat-model.md),
> [runbook](docs/operations/native-oidc-runbook.md), [`FORK.md`](FORK.md).

# Security and Vulnerability Policy and Workflow
The PagerDuty Security Team exists to provide help and advice related to Rundeck security issues and to provide coordination of the handling of security vulnerabilities.

## REPORTING A VULNERABILITY
We strongly encourage the reporting of potential security vulnerabilities with our Vulnerability Report Form. Please note that the Vulnerability Report Form should only be used for reporting undisclosed security vulnerabilities in Rundeck projects. We cannot accept regular bug reports or other security related queries via the Form. All issues submitted via the Form that do not relate to an undisclosed security problem in a Rundeck project will be ignored.

The general security mailing list address is: security@pagerduty.com. This is a private mailing list. Please submit one form for each vulnerability you are reporting.

## VULNERABILITY INFORMATION
Information on the published vulnerabilities for an Rundeck project can usually be found on the project's github wiki. If you can't find the information you are looking for on the project's github wiki, you should ask your question on StackOverflow. The Vulnerability Report Form should not be used to ask questions about : how to configure Rundeck securely; if a published vulnerability applies to specific versions of Rundeck that you are using; if a published vulnerability applies to the configuration of the Rundeck instance you are using; obtaining further information on a published vulnerability; the availability of patches and/or new releases to address a published vulnerability.

## VULNERABILITY HANDLING
An overview of the vulnerability handling process is: The reporter reports the vulnerability privately to Rundeck. The appropriate project's security team works privately with the reporter to resolve the vulnerability. A new release of the Rundeck package concerned is made that includes the fix. The vulnerability is publicly announced. 

[Click here to submit a vulnerability report](https://www.pagerduty.com/security/disclosure/)
