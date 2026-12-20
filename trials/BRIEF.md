# The brief

This is what each agent of the third round was given, word for word. Only the folders of the
machine it ran on are replaced by `<work>`, and the name of the service by `<service>`. It is here
so that the trial can be repeated with any agent and any model: start a service with
[zoo/zoo.js](zoo/zoo.js), give the agent a copy of this repository without `catalogue/` and
`trials/`, and hand it this text.

```
You are testing whether a written format is good enough for an agent to integrate, on its own, a service the format was never written for. Your work is an experiment: the honest report matters as much as the result.

GOAL
Write an OASI "service description" (one JSON document, no code) for <service>, and make it pass the acceptance test against a real, unmodified instance that is running locally. The description tells a generic Authority how to give a limited, temporary access to the service through the service's own API, how to read back what was really given, and how to remove it.

MATERIALS
1. A read-only snapshot of the OASI repository: <work>/oasi
   - Read spec/descriptions.md WHOLE first: the format, the safety rules, the acceptance test, and section 11 (a guide for writing a description for a service you have never seen).
   - spec/oasi.md section 6 defines the credential types.
   - examples/notes/notes.json is a complete example description.
   - Do NOT read src/ to learn how to write the description: the point is whether the specification alone is enough. You may look into src/ only to diagnose what you believe is a bug of the tool, and you must say so in the report.
2. The instance: its address, the administrator's secret and facts about the data in it are in <work>/<service>/secrets/zoo.json. Never print a secret in your report.
3. The service's own public documentation on the web. Use it as your source and fetch the pages you rely on. Where you rely on what you already know instead of a page, say so in the report.

TOOLS
- Static check:  node <work>/oasi/bin/oasi.js description check <file>
- Acceptance test:  node <work>/oasi/bin/oasi.js description test <file> --connection <json file with the connection inputs> --with <parameter>=<value> --outside <parameter>=<value> [--pairs all] [--expiry <seconds>] [--verbose]
  Section 10 of spec/descriptions.md explains them. Finish with a run that uses --pairs all, and with --expiry when your description claims that the service ends the access by itself.

RULES
- Work only inside <work>/<service>. Write the description to <service>.json there, and the connection inputs to secrets/connection.json there (file mode 0600). Save the output of your final test run as final.txt there.
- Choose the permissions as an owner would want to hand them out: few, small, in the words of someone who uses the service, each narrowed to one resource by parameters.
- Do not weaken a check to make it pass. When the service cannot show or enforce something, say so with guarantees, caveats or baseline, as the specification says.
- Leave the instance as you found it: when you finish, nothing you created remains in it beyond what the test removes itself. Verify this with the administrator's secret and say what you verified.
- Do not touch any Docker container and no other service or port. Do not install software globally. Do not leave processes running. Do not modify the snapshot.
- If you write helper scripts, keep them in your folder.

REPORT (your final message: plain text, at most 700 words)
1. Result: the last line of the final acceptance test, the command you ran (no secret values), and how many check and test runs it took to get there.
2. The permissions you chose, the guarantees you claim, the caveats.
3. Every point where the specification was unclear, wrong or silent, or where a message of the tool did not help you: name the section, what you expected, what happened. This is the most valuable part: be specific and complete.
4. What the format could not express for this service, if anything, and what you did instead.
5. Sources: the documentation pages you fetched (addresses), and what came from prior knowledge.
```

## What each brief added

Five of the six briefs said a little more than the text above. These are the additions, word for
word.

| Service | Added |
| --- | --- |
| Qdrant | Nothing. |
| CouchDB | To the rule on permissions: "Offer only what the service can really enforce, and say what it cannot." To the rule on leaving the instance as found: "and anything you changed on an existing object is back as it was". |
| InfluxDB | To the rule on permissions: "People name buckets by their name, not by an internal id." |
| Consul | To the rule on permissions: "(here: access to the key/value store under one key or prefix, reading and writing as separate permissions)". |
| ClickHouse | About the instance: "Only its HTTP interface is reachable." One more rule: "Values that come from a request must never be able to change the meaning of a statement sent to the service: say in the report how your description makes sure of that." |
| Kubernetes | About the instance: "It is only the API server with its store (no nodes, no controllers). Its TLS certificate is signed by a private authority, given there as "ca"." To the rule on permissions: "(here: at least reading the config maps of one namespace, and reading the secrets of one namespace, as separate permissions; add what you find sensible)". |

## The earlier rounds

The briefs of the first two rounds had the same parts in other words. What they said beyond
that is listed in [README.md](README.md#method), because it matters for reading the results.
