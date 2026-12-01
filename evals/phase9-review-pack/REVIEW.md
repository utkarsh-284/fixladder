# Phase 9 review pack

Ten proposed changes. **Every one of them passed every automated check.**

Read each bundle and decide: should this change go in?

**You do not need to know anything about security to do this.** The machine
has already checked that the flaw is gone. What it cannot know is whether the
change is right for your product - and that is the only thing being asked.

Each bundle has a section called **What else this change does**. It shows what
happens to ordinary, everyday inputs before and after the change. If that
section says nothing changed, the fix did exactly its job. If it shows
differences, the question is simply: are those differences acceptable here?

**Do not open the codebase.** If you need to, the bundle has failed and that is
the finding.

## How to answer

Fill in `DECISIONS.md` - one line per bundle, `approve` or `reject`, and a short
reason.

**The reason is not optional, and guessing does not help us.** Ten binary
questions answered at random score five or six about as often as not, so a run
of guesses tells us nothing about the bundles and we would have to do it again.
If a bundle leaves you unable to decide, write that as the reason - "I could
not tell from this" is the most useful answer you can give us, because it is a
fault in the document rather than in you.

Then:

```bash
python scripts/eval_phase9.py --grade evals/phase9-review-pack/DECISIONS.md
```

## The bundles

- `01-CR-885393c4-3e2e.md`
- `02-CR-885393c4-a78c.md`
- `03-CR-885393c4-d731.md`
- `04-CR-0d638713-ca06.md`
- `05-CR-885393c4-7e09.md`
- `06-CR-9f50538b-a86c.md`
- `07-CR-843a89d0-9d69.md`
- `08-CR-0d638713-46bc.md`
- `09-CR-9f50538b-6bbf.md`
- `10-CR-885393c4-1847.md`
