# XMOS Library Agent Guidance

Before making changes, read the repository-specific guidance below and the
[XMOS agent instructions](https://github.com/xmos/xskills/blob/main/AGENTS.md).
Follow the central instructions to identify and consult relevant xskills guidance.

If central guidance is inaccessible, use this repository's README and relevant
documentation, preserve existing APIs and compatibility requirements, and report
the access limitation and any material verification gaps.

## Repository-Specific Guidance

<!--
Add only information an agent needs that this repository's README and
documentation do not already cover. Link to that documentation rather than
repeating it, and do not duplicate shared xskills instructions. Leave this
section empty if there is nothing to add.
-->


- Never commit WiFi credentials or test keys. `wifi_credentials.h`,
  `test_ca.h` and `test_certs/` are ignored by git.
- `tls_client.xc` is xC: `port` is a keyword, and timer waits must be under
  2^31 ticks (21 s); count longer periods in ticks of the task's timer.
