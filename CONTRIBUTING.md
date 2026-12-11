# Adding a detection

Every rule goes through the same loop. CI enforces each step.

1. **Write the rule** in `rules/<product>/<category>/` using the file name
   `<category>_<product>_<what_it_detects>.yml`, for example
   `proc_creation_win_rundll32_comsvcs_minidump.yml`. Use a fresh UUID
   (`python -c "import uuid; print(uuid.uuid4())"`), at least one ATT&CK
   technique tag and its tactic tag, a realistic `falsepositives` list and a level.
2. **Add unit fixtures** in `tests/fixtures/<same file name>.yml` with at least one
   `true_positives` event and one `true_negatives` event. Negatives should be the
   benign activity you expect to see in a real environment.
3. **Map a public dataset** in `tests/datasets.yml` that contains the real attack.
   [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) has
   recordings for many ATT&CK techniques.
4. **Regenerate artefacts** and commit them:

   ```bash
   make convert coverage
   make validate test test-datasets
   ```

5. Open a pull request. CI runs `sigma check`, the house-style validator, the
   unit tests and the dataset replay, and fails if the committed queries or
   coverage files are stale.

## Tuning a noisy rule

Add the benign event that caused the alert to `true_negatives` first, watch the
test fail, then add a `filter_*` selection to the rule until it passes. This keeps
a record of every tuning decision.
