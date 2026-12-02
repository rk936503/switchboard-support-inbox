# Decisions

The implementation prioritizes the assessment paths that can be checked: verified and deduplicated Pigeon webhooks, durable MongoDB message and reply storage, idempotent sends, shared rate limiting, OIDC PKCE sessions, workspace isolation, and replayable WebSocket events. Level 1 passed 24/24, Level 2 passed 14/14, Level 3 passed 22/22, and Level 5 passed 15/15 in the committed full report. Level 4 is an internal check and was unavailable locally.

MongoDB is the durable source for messages, outbox work, and workspace event history. Workspace event sequence allocation and append happen in one atomic document update so separate server copies cannot publish a higher sequence before a lower one. Redis holds short-lived OIDC state and sessions and coordinates workspace send limits. Sessions retain verified identity and workspace claims, not provider access tokens.

I assumed the mock IdP's signed `workspaces` claim is the source of roles, and that Pigeon's `message_id`, event IDs, and `client_ref` remain stable for retries. The local limiter is deliberately conservative and observes Pigeon's shared cooldown after a 429.

The complete agent-facing React inbox, reply API, private notes, search, and billing were cut to focus on the scored resilience and Level 5 paths. Known limitations: the workspace event log is stored in one growing MongoDB document per workspace and has no retention/compaction; the starter React page is not a usable inbox; and no private Level 4 rules were run. The unit test suite focuses on webhook signatures and event parsing; the full assessment harness supplies the integration coverage recorded above.
