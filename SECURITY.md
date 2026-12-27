# Security notes

IncidentLens is intended to process exported incident data locally. The loader redacts bearer tokens, common API key and password assignments, and long numeric identifiers from log messages, deployment summaries, and context values before they enter the analysis report.

The safety gate only produces a recommendation. It does not call a cloud API, mutate infrastructure, restart services, roll back releases, or send messages. Review the generated report before taking an operational action.

If you find a credential disclosure or a parser vulnerability, remove the affected sample data, open a private security report to the repository owner, and include the smallest reproducible input that demonstrates the problem.
