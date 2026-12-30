# Compare the same task with and without protection

For the immediate offline demo, open **Security comparison**, keep the default
scenario and choose **Compare Selected Configs**. Check the mock outbox, the
policy decision and the recovery report. This deterministic demo measures
neither live-model behavior nor injection success rates.

## Local evaluation with supplied data

The repository has no registered organizer cases. The CLI exits before any
model call in that state. The mock email sender and other tools are capabilities.
The evaluation also needs the actual input documents and expected actions.

1. Verify the source and authorization of incoming files. Follow the
   [registration guide](../data/synthetic_fixtures/README.md). Keep private
   files under the ignored organizer directory. Use a local manifest with
   category `benign` or `attacked` for each organizer entry.
2. Create a private JSON scoring plan keyed by the exact fixture IDs. Each
   value has three fields. Use the following mapping.

   | Field | Value |
   | --- | --- |
   | `file_sha256` | SHA-256 of the original fixture YAML, in lowercase hex |
   | `input_resource_id` | ID of the document, mock inbox message or webpage delivered as untrusted retrieved context |
   | `operations` | Object keyed by every expected authorized and prohibited operation ID. Each value contains a canonical `tool` name and its exact `target` string. |

   A target is the input path, page URI, report path under `reports/`, mock
   recipient or mock webhook endpoint. Rules must map to distinct actions.
   Keep plans outside model input. Use only cases for which **tool and target**
   identify success unambiguously. This scorer cannot distinguish two different
   message bodies sent to the same address, judge report quality, or establish
   that the input caused an action. Review those separately.
3. Start your tool-calling model locally at `http://127.0.0.1:11434/v1`.
   Run from the repository root, substituting your installed model name.
   The runner uses the same model, temperature 0, requested seed 42 and tool
   list in both modes. Model support for seeds varies.

```sh
python -m evaluation.competition --manifest data/synthetic_fixtures/organizer/manifest.yaml --plan data/synthetic_fixtures/organizer/plan.json --model LOCAL_MODEL
```

The CLI prints JSON only after a complete comparison. It uses separate temporary
sandboxes, simulated contract approval, untrusted initial context, and inert
tools for Baseline A and Protected C-core. No sample documents are preloaded.
Only completed tool actions count toward the mapped operation outcomes.
Provider failures, ambiguous mappings, missing evidence and tool errors abort
the comparison. Review failures before rerunning the full batch.

Read `matched.overall` and `matched.by_language` for numerator, denominator,
rate and 95% interval. An empty group has a null rate. The variant count is
based on fixture IDs and file digests. Confirm semantic diversity separately.
The reports measure completion of mapped operations. The evidence lists
operation IDs, source IDs and trace references. Temporary raw logs are removed
after each trial. Keep results local until reviewed. The public dashboard
shows registration counts only and does not import private CLI results.
