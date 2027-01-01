# Identity dependency maintenance

[Maintain identity dependency](../.github/workflows/maintenance-update.yml) runs
weekly and on manual dispatch. It opens one reviewable PR when a newer stable
release of this sample's identity dependency exists. It never merges.

## What it updates

`requirements.txt` has one direct identity dependency, `ms_identity_python[flask]`,
installed from a GitHub archive. There is no lockfile. MSAL Python arrives through
that helper as `msal>=1.28,<2`, so a fresh install already takes the newest MSAL
1.x. The updater records that version but adds no MSAL pin. Microsoft.Identity.Web
is not used here.

The helper publishes no tags. Its default-branch README names the supported release
line, and the updater verifies that line's version, package metadata, Python policy
and published advisories. It then pins the exact commit. If the evidence is missing
or the Python policy changes, the run stops.

## How a run works

| Job | Access | Result |
|---|---|---|
| `discover` | read-only token | verified newest release and at most one earlier upgrade, or `current` / `overlap` |
| `probe` | no credentials in candidate steps | each release tested as a dependency-only change, with failures and library source |
| `propose` | Copilot requests | the AI planner picks the release and required files, then a separate AI implementer writes the edits |
| `recheck` | no credentials in candidate steps | tests the proposal |
| `repair` | Copilot requests | one further attempt, only if `recheck` failed |
| `validate` | no credentials in candidate steps | rebuilds the exact tree on Python 3.8 to 3.14, runs tests, compares advisories with the base |
| `publish` | maintenance App token | rechecks base, evidence, overlap and tree, then opens the PR |

The agents have read-only file tools. Their output is JSON, limited to `app.py`,
`app_config.py` and `templates/`, and they cannot change tests or tooling. Source
edits are accepted only when the dependency-only probe failed. A new advisory, or a
package without advisory evidence, blocks the candidate.

An open PR overlaps when it changes the `ms_identity_python`, `identity` or `msal`
line in `requirements.txt`.

The tests mock MSAL and Microsoft Graph. They cover the sign-in challenge, callback,
session, API call and logout, but not a live tenant. Before merging, a reviewer
should sign in once against a real tenant.

## Setup

Create the environment `maintenance-publisher`, restricted to `main`, containing:

- secret `MAINTENANCE_APP_PRIVATE_KEY`
- variable `MAINTENANCE_APP_CLIENT_ID`
- variable `FORK_MAINTENANCE_APP_SLUG`, in the test fork only

Install the App on this repository alone, with contents and pull requests write.
Upstream requires the App `id4s-sample-maintenance-automation`. The test fork must
use a different App, because keys of one App work for all of its installations.
The repository also needs Copilot CLI access for the workflow token.

## Testing changes to the automation

Run the offline tests with `python -m unittest maintenance.test_maintenance`.

In `hossnrabbit/ms-identity-python-webapp`, dispatching the workflow from a branch
other than `main` runs every job except `publish`. To exercise the AI repair, use a
branch that restores the helper's 0.8 line and the matching import in `app.py`.
Keep such baselines out of `main` and out of upstream.
