# Public website release checks

Apply these checks to every change in this directory before review.
Use the pinned files and compiler in [the release procedure](README.md).
Retain the isolated build log, control results, diff and disposition of
each finding. Connect to the public workers only in the release step.

## Corrective action for the December 14 reviews

The first tests exercised individual readers and inspected output examples.
They missed interactions between readers, writers and the store. Initial
transport doubles copied files before simulating a changed registration.
They checked only the catalog, so a wrong repository could go undetected.
The checks now use distinct repositories, real local rsync, live file locks,
independent expected output files and deliberate interruptions.

| Finding class | Why the earlier check missed it | Required evidence |
| --- | --- | --- |
| Round 1. A second reader loses its burst | One reader was tested against one quota | Run the two distinct client identities, refill, slot release, search and write controls. Require both the reduced individual limit and reduced shared budget to fail. |
| Rounds 1 and 2. Missing, repeated, private or excluded input could advance a public project | The first positive used one eligible default branch in both stores | Run absent, duplicate, duplicate-owner, private, wrongid, excluded-default and missing-ref in the isolated publisher test. Require refusal at the affected stage and no later verification. |
| Rounds 2 and 3. Late registration can be overwritten during a copy | A prior check and a protected final row did not cover the repository write itself. A copy double hid partial updates and same-second ref changes. | Run the real two transfers in `test-publisher.sh`. The receiver must observe both locks. Substitute an independent repository and change identity, visibility, row or uniqueness before each phase. Compare every destination file, ref, previous object and registration after refusal. Change visibility once more before the final row. Force equal ref times and sizes on the positive path. |
| Rounds 1 through 3. Stale membership, timer overlap and two renames | Old static URLs survived and a successful start could join an older build. One example did not compare both files. An empty public set was confused with interrupted input. | Compare XML and TSV with fixtures in separate assertions. Include one omitted static project, one duplicate public project, a private-only catalog, empty input, both stale cases, a second-rename failure and recovery. Require one retry in the timer race, failure after two stale runs and fresh reads after replacing a file. A zero-row source requires the withdrawal procedure. |
| Rounds 2 and 3. Method response drift | Testing a successful method missed the response header for an unsupported method. One repair covered only the compiler. | Check all three selectors and their allow modes in the isolated build. Confirm method headers plus successful requests on an isolated listener for both worker configurations before installing. |

Run every shell block in the release procedure in order, starting from an
empty build directory. The publisher test uses neither a production host
nor real registration data. Repeat it with a disposable copy of the hook
missing each receiver guard in turn, the identity check, the row check and
the second-phase checksum. Every altered hook must fail. Test a smaller
shared reader budget and a lower single-client budget in separate binaries.

Treat an interrupted pair of file renames as a failed publication. Neither
a manually inspected line nor a successful service start replaces a byte
comparison. Never infer a live deployment from these isolated checks.
