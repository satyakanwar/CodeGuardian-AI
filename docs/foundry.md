# Microsoft Foundry / Agent Framework integration (planned)

The Report Validation Agent has an engine seam, `REPORT_VALIDATOR_ENGINE=local|foundry`.

- **local** (default, implemented and tested): runs the deterministic checks for integrity, structure, counts, supported findings, paths and lines.
- **foundry** (planned): additionally sends the executive summary and the recomputed counts to an agent hosted in Microsoft Foundry Agent Service, called through Microsoft Agent Framework, for a narrative-consistency review.

`FoundryNarrativeChecker` in `services/agents/report_validator.py` is the integration point. It reports itself as unavailable until
`FOUNDRY_PROJECT_ENDPOINT` and `FOUNDRY_AGENT_ID` are set, and the deterministic checks always decide. To complete it:
1. create a Foundry project;
2. create an agent with the review instructions;
3. grant the agents' managed identity access to the project;
4. implement `check()` with the Agent Framework client for your SDK version.

The same seam is intended for the planned Microsoft Agent Framework comparison.
