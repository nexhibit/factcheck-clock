# The clock

A small public log of published fact-checks, with timestamps anyone can check. Once a day it records which fact-checks exist and what media they are about. Each record is fingerprinted and anchored in Bitcoin through [OpenTimestamps](https://opentimestamps.org).

**Why.** A record of *when something was first seen* is the one asset only time can create. Code, money and partners can come later; a lost day cannot be added later. This repository starts that clock at no cost. It is the seed of a larger open protocol for a tamper-evident record of news claims. That concept will be published separately.

## What it stores

Entries need a claim and a verdict in words; other pages that use the ClaimReview tag are skipped. For each fact-check found in the feeds in `feeds.txt`, or added in the last 30 days to the public [Data Commons ClaimReview feed](https://datacommons.org/factcheck/download) (CC BY):

- the fact-check's URL, publisher and date;
- from its [ClaimReview](https://schema.org/ClaimReview) markup: the claim as the fact-checker summarised it, the rating, and **SHA-256 hashes** of the links to where the claim appeared. Those links often point to posts by ordinary people, so the log does not republish them; anyone holding a link can hash it (exactly as the fact-checker published it) and look it up;
- a fingerprint of the article's lead image: SHA-256 for exact matches, and a 64-bit dHash for recycled or re-encoded copies.

It stores **no media, no article text and no readable links to people's posts.** Pages without ClaimReview markup are skipped.

## How the proof works

Each run adds two new files and never changes older ones:

- `log/YYYY/<run>.jsonl` holds the entries, one per line.
- `log/YYYY/<run>.idx` starts with the hash of the previous `.idx`, followed by one SHA-256 per entry.

The `.idx` is stamped with OpenTimestamps (`.idx.ots`). A stamp becomes Bitcoin-anchored a few hours later, and each run upgrades the pending stamps. Each `.idx` names the one before it, so the latest stamp vouches for the whole history.

To check the history:

```
python clock.py --verify                              # hash chain and every entry
ots verify log/2026/<run>.idx.ots                     # the Bitcoin anchor (needs the ots client)
```

You can also check a stamp in the browser at <https://opentimestamps.org>.

## Removal

If an entry harms someone, open an issue or ask the maintainer. The entry is replaced by a tombstone that keeps only its hash:

```
python clock.py --redact <entry-sha256> <reason>
```

The stamps stay valid, because they cover the hash, not the text. Every redaction is listed in `state/redactions.txt`, so removals are visible and the text is gone. `state/redacted-urls.txt` keeps a hash of the article address, so a later run does not log it again.

## Running it

A GitHub Actions workflow runs it daily (`.github/workflows/clock.yml`), for free on a public repository. To run it by hand:

```
pip install -r requirements.txt
python clock.py
```

Optionally, it can also ask the Wayback Machine to save every fact-check page. Set `IA_ACCESS_KEY` and `IA_SECRET_KEY` as repository secrets; keys from a free archive.org account work.

Python standard library, plus `opentimestamps-client` and `Pillow`.

## Licence

Code: [MIT](LICENSE). Log data (`log/`, `state/`): [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/), public domain, reuse freely.
