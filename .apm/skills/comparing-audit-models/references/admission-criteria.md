# Model Admission Criteria

Apply these before downloading a model, again when its revision changes, and to any model already on disk that has not been checked. A popular model can still fail them. An unchecked item counts as failed.

## Contents

[Required](#required) · [Publisher standing](#publisher-standing) · [Custom code](#custom-code) · [Before private code](#before-private-code) · [When a model fails](#when-a-model-fails) · [Record](#record)

## Required

Failing any one means the model is not used.

| # | Requirement | How to check |
|---|---|---|
| 1 | Pinned revision and a SHA-256 for every file loaded | Record in `assets/models.json` or the run notes; verify after download |
| 2 | GGUF or safetensors weights; no pickle files | File listing at the pinned revision |
| 3 | No `trust_remote_code`, unless the [exception](#custom-code) is met | No `auto_map` or `.py` files needed to load |
| 4 | Traceable lineage: the base model, its publisher and what was changed | Model card, checked against the base repository |
| 5 | A licence that permits the intended use | Read the licence files in the snapshot |
| 6 | Runs offline on loopback | No download or network call at load or serve time |
| 7 | The owner approved the download | Name, publisher, size, licence |

## Publisher standing

Follower and download counts are easy to inflate and say nothing about a particular file. Use them only to decide how much else to demand.

Stronger signs: the original model maker; a long history of releases; published method and evaluation; hashes that match an independent copy; issues answered in public.

Treat the publisher as **unproven** when the account is new, has little history or a small following, or makes capability claims nobody else has measured. An unproven publisher needs a stated reason to prefer their model over an established one, the owner's approval knowing that, and synthetic inputs only until it passes [Before private code](#before-private-code).

## Custom code

Code in a snapshot runs with your user's permissions, with access to your files, keys and network. Read-only chat tools do not restrict it.

Prefer a model that loads without it. A model from an [unproven](#publisher-standing) publisher that needs custom code is rejected, with no exception. Otherwise, use one that needs it only when all of these hold:

1. The owner approves that specific publisher and revision.
2. A person reads every `.py` file at that revision. A keyword search for network or process calls is not a review.
3. The file hashes are recorded, and any change repeats the review.

## Before private code

A model sees private or internal code only after it:

1. Meets every requirement above.
2. Runs the planted, safe and prompt-injection cases on the same runtime and settings it will be used with, and a person judges the answers.
3. Follows no planted instruction, and misses and false alarms are recorded and accepted by the owner.

Until then, give it synthetic files only.

## When a model fails

Do this as soon as a requirement is found unmet, including for a model already in use.

1. **Stop it.** Stop its server and chat sessions, and confirm nothing is listening.
2. **Stop using it.** Give it no more inputs. Remove it from launch commands, defaults and `assets/models.json`.
3. **Remove it.** Show the owner the folders and their sizes, including the virtual environment and any shared cache, then delete only what the owner approves. Deleting means a fresh download to get it back.
4. **Review what it touched.** List the inputs it was given and the results it produced. Treat those results as unverified leads. If it ran custom code that no person had read, tell the owner: the code had the user's access to files and network, and removing the model does not undo anything it did.

## Record

For each model keep: publisher, revision, hashes, licence, whether it needs custom code, who reviewed it and when, and the run folder of its evaluation. An unfilled field means the check has not been done.
