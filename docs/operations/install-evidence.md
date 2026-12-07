# Where install evidence comes from

Written for oaf-api#247. A ticket whose *done when* says **"proven on a real install"** should not
have to re-derive any of this.

## The one place `-m install` tests run

`.github/workflows/install.yml`, job **`install`**, on `[self-hosted, heavy]`.

**It is `workflow_dispatch` only until the compose input lands**, and that is a decision rather than
an omission. The job cannot pass yet (see *The open input*), so on `pull_request` it would be red on
every pull request in this repository, across every lane, for as long as that takes — and oaf-api#245
is open about precisely that harm here: a permanently red signal is one nobody reads, so the next
real failure arrives in a set everyone has learned to ignore. The red would also buy no enforcement,
since a job that cannot pass must not be a required check.

**What makes the quiet acceptable is that the gap is held open elsewhere:** oaf-api#133 stays open
until these six run green, and #247 records the gate. Put `pull_request` back when the input lands;
only then can it be made required.

They cannot run anywhere else, and that is a property of the inputs rather than a preference.
An install test does `docker compose up` of the whole platform, which needs three things at once:

| it needs | where that is |
|---|---|
| this branch's `oaf-api` image | built in the job; the build fetches the **private** `oaf-kernel` through `webfactory/ssh-agent` with `secrets.OAF_KERNEL_DEPLOY_KEY` |
| the images the install **pins by digest** | a ghcr credential; the runner's `docker/login-action` with the job's `GITHUB_TOKEN` |
| the generated `compose.yaml` | the **private** glue repository — see *The open input* below |

Measured 2026-11-05 across the development hosts: **no host has the first two together.**
`the runner host` already holds the pinned images, because it hosts the runners, and still has no ssh
agent for the kernel fetch. `the build host` has a ghcr credential through Docker Desktop and not the
pinned images. `the spare host` has neither.

**And that is the right answer, not a gap to paper over.** The credential that makes the build work
is a repository secret used by a runner. Handing it to a development session would move a deploy key
somewhere it is not scoped for, so the evidence comes from CI, on the runner, where the key and the
images already are. A pull request's **own** CI run is the validation.

## What a green `install` job claims, and what it does not

**Claims:** `docker compose up` with no file edited and no `.env` brought every service to a healthy
state; one setup link reached the first-boot log; each service read its own token and no other's; the
secrets volume held exactly the expected password files and not `oaf_maint`'s; every service mounted
from that volume exactly the files the generated compose file declares for it, and a service that
declares none mounted none; no master key was created; `oaf-admin setup-link` refused without the operator's credential; and the operator password
was not readable from a service container. And, driven from the host as the operator (oaf-api#333): `oaf-admin
backup` wrote a real dump of the install and the sealed backup of its master key, recorded a
finished `backup` window, and left out a retired key past retention while carrying it under a
longer one.

**Does not claim** that those declared mounts are *minimal*. That check derives its expectation from
the compose file, so it proves the install conforms to its declaration and cannot audit the
declaration; whether each service needs each password it is given is a reviewed, written
reconciliation (oaf-api#323, second half), not a test.

**Nor** anything about a *published* image. The job builds and `--load`s this branch's
image and the fixture substitutes it for the pinned digest, which is the point: the commands under
test are usually new code, so no published image contains them. It also asserts that it is testing
what it built (`the image this job tests is the one it built`), because a job whose build silently
did nothing would run the whole suite against the published image — green, and about other code.

## Why zero selected is a failure

This is the repository's first marker-selected suite, so the empty-selection case had no precedent
to inherit, and it is guarded in three places on purpose:

1. **the marker is registered** in `pyproject.toml`, and `--strict-markers` makes an unregistered
   one an error. A typo — `pytest.mark.instal` — would otherwise leave the test unmarked, so the
   ordinary suite would run it (and fail, having no docker) while `-m install` selected nothing and
   reported success;
2. **pytest's own exit 5** (`no tests ran`) fails the step when `-m install` selects nothing;
3. **`INSTALL_TESTS` in `tests/commands/conftest.py`** asserts the selection is *exactly* the
   expected set. Zero announces itself; **three of six exits 0** and reads precisely like a passing
   install suite. That is the case the list exists for.

The job then reads the count back out of the run's own output rather than trusting it, and fails if
the line is absent — a step that cannot find the number does not get to say the number was fine.

## Running them outside CI

You can, if you have the three inputs. Set `OAF_SMOKE_COMPOSE` to a generated compose file and
`OAF_SMOKE_IMAGE` to an `oaf-api` image built from your tree, then:

```
uv run pytest -v -m install tests/commands
```

The fixture raises `pytest.UsageError` — not a skip — when either is missing. **Never commit a copy
of the generated `compose.yaml` into this repository to make this easier.** A copied 190-line
generated file drifts from its generator silently, and "the install as it ships" is the only thing
these tests are for.

## The open input

The generated `compose.yaml` lives in the private glue repository. This repository's `GITHUB_TOKEN`
is scoped to this repository, and the one deploy key it holds is `oaf-kernel`'s, which by design
reaches one repository. **So no credential available here can fetch that file today**, and the job
fails by name rather than skipping, because a skip reads as a pass.

Two routes are wired in the job, so whichever is chosen needs no further code:
`vars.OAF_INSTALL_COMPOSE_URL` (a fetchable published copy — **preferred**, no credential) and
`secrets.OAF_GLUE_DEPLOY_KEY` (a read-only deploy key — held by a maintainer, and only if the first is
infeasible).

**The choice is deferred to OpenAgenticFramework#212**, which adds the `first-boot` service and the
token volumes to the generator: the glue repository's committed `compose.yaml` contains zero
occurrences of `first-boot` today, so #212 creates the file this job has to read.

**Until then this job is red, by design**, and it must not be made a required check while it is —
`install` turning red is currently a true statement that this repository has no install evidence
yet, and oaf-api#133 stays open for the same reason.
