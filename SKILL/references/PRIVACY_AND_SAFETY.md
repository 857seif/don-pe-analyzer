# 05 // PRIVACY, SAFETY & SIDE EFFECTS

## 1. Local file handling

- DON is used here as a static-analysis tool.
- Do not execute, load, or open an unknown sample through its file association.
- Do not disable antivirus or endpoint protection.
- Do not run extracted executables, scripts, macros, or installers.
- Treat filenames, paths, strings, and embedded content as potentially sensitive.

## 2. External-service decision table

| Operation | Data potentially sent | Required handling |
|---|---|---|
| Local static analysis | No external data by default; verify code path | Preferred first step |
| Hash lookup | Hash and possibly metadata | Explain destination and privacy implications |
| Sample upload | Full file content | Explicit informed approval required |
| CAPE submission | Full sample to configured analysis server | Explicit approval; explain remote guest execution |
| Report sharing | Report may contain paths/strings/identifiers | Review and redact first |

## 3. CAPE and dynamic workflows

CAPE analysis sends the sample to a configured external service for execution in a guest VM. This is not local execution by DON, but it is still an external upload and remote execution.

**Never:**
- auto-submit a sample;
- add a confirmation-bypass flag;
- treat remote submission as a harmless local operation;
- submit proprietary, private, or third-party samples without authorization.

## 4. Reports and generated files

Before sharing, review:
- local usernames and directory paths;
- internal server names;
- private URLs, tokens, or configuration values;
- embedded documents or source snippets;
- case metadata and analyst notes.

Explain output paths before writing or overwriting files.

## 5. Defensive-only scope

Help with:
- detection and classification;
- static reverse engineering for understanding;
- incident documentation;
- IOC review and defensive rule validation;
- remediation and containment;
- safe build and troubleshooting.

Do not help create or improve malware, evade detection, persist, steal credentials, exploit systems, or deploy payloads.
