# FIDO tracker investigation (2026-12-20)

`gh workflow view 454641306` and `gh run list --workflow 454641306`
show an active workflow on default branch main, with five successful scheduled
runs from December 16 through 19. The workflow API reports creation at
2026-12-15T05:27:11Z (main commit 9eba145). There are no runs before then.
The daily cron was valid, with no path filters; issues:write was already granted.
There is no evidence of inactivity disabling. The available history does not
explain why the December 15 tick was absent; it cannot support a claim that this
workflow never ran. No repository settings were changed.

The first run (49705712009) reported no patch. December 19 run 50491665282
verified live serial 312 against lock 310. Locks remain unchanged in this fix.

The tracker now schedules twice daily, allows dispatch on the selected branch,
and uses the acquisition verifier with fresh CRLs. Report mode can describe
fully authenticated same-serial byte drift; build and refresh modes still reject
it. Rollback and all authentication/expiry checks remain enforced in every mode.
The existing download helper retries transient failures at most three times.

Every observation fetches live bytes: restoring the build's locked bytes would
hide upstream changes. Successfully verified bytes are saved under the build's
existing SHA-256 cache key. Consumers still verify them on cache hits. Timestamps
and CRL renewal do not affect the issue checkpoint. Comment tokens make retries
after a successful comment and failed checkpoint write idempotent.

Mocked tests cover notification stability, drift, resolution, assignment,
reopening, and feed-to-report invocation without touching a live issue.
