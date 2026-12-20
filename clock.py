#!/usr/bin/env python3
"""The clock: a tiny append-only, timestamped log of published fact-checks.

Each run:
  1. reads the fact-checkers' RSS/Atom feeds listed in feeds.txt;
  2. for each new article, extracts its ClaimReview markup (claim, rating,
     hashes of the links to where the claim appeared) and fingerprints its lead image (SHA-256 plus
     a 64-bit perceptual dHash, so recycled pictures can be matched later);
  3. writes one new file pair, never touching older files:
       log/YYYY/<run>.jsonl  the entries, one JSON object per line
       log/YYYY/<run>.idx    a header naming the previous .idx and its
                             SHA-256, then one SHA-256 per entry line
  4. stamps the .idx with OpenTimestamps (anchored in Bitcoin a few hours
     later) and upgrades earlier pending stamps;
  5. optionally asks the Wayback Machine to save each fact-check page.

Because each .idx names the hash of the one before it, one stamp vouches for
the whole history up to that run. Because the .idx holds hashes of lines, an
entry can later be redacted (replaced by a tombstone) without breaking the
proof for the others.

Usage:  python clock.py            run once
        python clock.py --verify   check the hash chain and all entries
        python clock.py --redact <entry-sha256> <reason>
"""
import hashlib, html, io, json, os, re, subprocess, sys, time
import urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG, STATE = ROOT / "log", ROOT / "state"
SEEN, HEAD = STATE / "seen.txt", STATE / "HEAD"
UA = "factcheck-clock/0.1 (public-interest archive; see repository README)"
MAX_NEW = int(os.environ.get("CLOCK_MAX_NEW", "80"))   # articles per run
MAX_BYTES = 10 * 1024 * 1024
PAUSE = 1.0                                             # seconds between requests


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def fetch(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("too large")
    time.sleep(PAUSE)
    return body


# ---------- reading feeds and pages ----------

def feed_links(xml_bytes):
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:                     # broken XML (e.g. undeclared prefix): fall back
        text = xml_bytes.decode("utf-8", "replace")
        return [html.unescape(l.strip()) for l in
                re.findall(r"<item[^>]*>.*?<link>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</link>", text, re.S)]
    links = []
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "item":                                   # RSS 2.0
            for c in el:
                if c.tag.rsplit("}", 1)[-1] == "link" and (c.text or "").strip():
                    links.append(c.text.strip())
                    break
        elif tag == "entry":                                # Atom
            for c in el:
                if c.tag.rsplit("}", 1)[-1] == "link" and c.get("rel", "alternate") == "alternate":
                    links.append(c.get("href"))
                    break
    return [l for l in links if l]


LDJSON = re.compile(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', re.S | re.I)
OGIMG = re.compile(r'<meta[^>]+(?:property|name)=["\']og:image["\'][^>]*>', re.I)
CONTENT = re.compile(r'content=["\']([^"\']+)["\']', re.I)


def walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def as_list(x):
    return x if isinstance(x, list) else ([] if x is None else [x])


def urls_of(x):
    out = []
    for a in as_list(x):
        u = a.get("url") if isinstance(a, dict) else a
        if isinstance(u, str) and u.startswith("http"):
            out.append(u)
    return out


def hashed(urls):
    """Links to where a claim appeared are often posts by ordinary people, so
    the log keeps only their SHA-256: anyone holding a link can check it, but
    the log does not broadcast it (fingerprints, not content)."""
    return [sha256(u.encode()) for u in urls]


def claim_reviews(page):
    reviews, publisher, published = [], None, None
    for block in LDJSON.findall(page):
        try:
            data = json.loads(html.unescape(block.strip()))
        except ValueError:
            continue
        for n in walk(data):
            types = as_list(n.get("@type"))
            if "ClaimReview" not in types:
                continue
            item = n.get("itemReviewed") or {}
            rating = n.get("reviewRating") or {}
            author = n.get("author") or {}
            if isinstance(author, list):
                author = author[0] if author else {}
            publisher = publisher or (author.get("name") if isinstance(author, dict) else None)
            published = published or n.get("datePublished")
            reviews.append({
                "claim": n.get("claimReviewed"),
                "rating": rating.get("alternateName") if isinstance(rating, dict) else None,
                "claim_date": item.get("datePublished") if isinstance(item, dict) else None,
                "appearances_sha256": hashed(urls_of(item.get("appearance")))
                                      if isinstance(item, dict) else [],
                "first_appearance_sha256": (hashed(urls_of(item.get("firstAppearance"))) or [None])[0]
                                           if isinstance(item, dict) else None,
            })
    return reviews, publisher, published


def fingerprint_image(url):
    body = fetch(url)
    fp = {"url": url, "sha256": sha256(body), "bytes": len(body), "dhash": None}
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(body)).convert("L").resize((9, 8))
        px = img.tobytes()
        bits = "".join("1" if px[r * 9 + c] > px[r * 9 + c + 1] else "0"
                       for r in range(8) for c in range(8))
        fp["dhash"] = f"{int(bits, 2):016x}"
    except Exception:
        pass
    return fp


def wayback_save(url):
    key, secret = os.environ.get("IA_ACCESS_KEY"), os.environ.get("IA_SECRET_KEY")
    if not (key and secret):
        return None
    try:
        r = fetch("https://web.archive.org/save", urllib.parse.urlencode({"url": url}).encode(),
                  {"Accept": "application/json", "Authorization": f"LOW {key}:{secret}"})
        return json.loads(r).get("job_id")
    except Exception as e:
        return f"error: {type(e).__name__}"


# ---------- the log ----------

def read_head():
    if HEAD.exists():
        path, digest = HEAD.read_text().split()
        return path, digest
    return None, "0" * 64


def ots(*args):
    try:
        return subprocess.run(["ots", *args], capture_output=True, text=True, timeout=120).returncode
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def run():
    STATE.mkdir(exist_ok=True)
    seen = set(SEEN.read_text().split()) if SEEN.exists() else set()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    stamp = now.strftime("%Y-%m-%dT%H%M%SZ")

    new, status = [], {}
    for line in (ROOT / "feeds.txt").read_text().splitlines():
        feed = line.split("#", 1)[0].strip()
        if not feed:
            continue
        try:
            links = feed_links(fetch(feed))
            status[feed] = [len(links), 0, 0]       # links in feed, new, fact-checks logged
            for link in links:
                if link not in seen and link not in [n[0] for n in new]:
                    new.append((link, feed))
                    status[feed][1] += 1
        except Exception as e:
            status[feed] = f"error {getattr(e, 'code', '')} {type(e).__name__}".replace("  ", " ")
            print(f"feed failed: {feed}: {status[feed]}", file=sys.stderr)
    new = new[:MAX_NEW]

    entries = []
    for link, feed in new:
        try:
            page = fetch(link).decode("utf-8", "replace")
        except Exception as e:
            print(f"page failed: {link}: {type(e).__name__}", file=sys.stderr)
            if getattr(e, "code", None) in (404, 410):   # gone for good: stop retrying
                seen.add(link)
            continue
        seen.add(link)
        reviews, publisher, published = claim_reviews(page)
        if not reviews:            # not a fact-check (news, podcast, ...): remember, don't log
            continue
        media = []
        m = OGIMG.search(page)
        c = CONTENT.search(m.group(0)) if m else None
        if c:
            try:
                media.append(fingerprint_image(urllib.parse.urljoin(link, html.unescape(c.group(1)))))
            except Exception as e:
                print(f"image failed: {link}: {type(e).__name__}", file=sys.stderr)
        status[feed][2] += 1
        entries.append({
            "v": 1, "seen": now.isoformat().replace("+00:00", "Z"),
            "factcheck": {"url": link, "feed": feed, "publisher": publisher, "published": published},
            "reviews": reviews, "media": media, "wayback_job": wayback_save(link),
        })

    if entries:
        prev_path, prev_digest = read_head()
        year = LOG / stamp[:4]
        year.mkdir(parents=True, exist_ok=True)
        jl, idx = year / f"{stamp}.jsonl", year / f"{stamp}.idx"
        lines = [json.dumps(e, ensure_ascii=False, sort_keys=True) for e in entries]
        jl.write_text("\n".join(lines) + "\n")
        idx.write_text(f"prev {prev_path or '-'} {prev_digest}\n"
                       + "".join(sha256(l.encode()) + "\n" for l in lines))
        rel = idx.relative_to(ROOT).as_posix()
        HEAD.write_text(f"{rel} {sha256(idx.read_bytes())}\n")
    for idx in sorted(LOG.rglob("*.idx")):             # stamp new runs, retry failed ones
        if not idx.with_name(idx.name + ".ots").exists():
            rc = ots("stamp", str(idx))
            if rc != 0:
                print(f"stamp failed ({'ots missing' if rc is None else rc}): {idx.name}, retry next run",
                      file=sys.stderr)
    for pending in LOG.rglob("*.ots"):                  # pending -> Bitcoin-anchored
        ots("upgrade", str(pending))
    SEEN.write_text("".join(s + "\n" for s in sorted(seen)))
    # which feeds work: overwritten each run, so the repository always shows the latest
    (STATE / "feeds-status.txt").write_text(f"# {stamp}: links in feed / new / fact-checks logged\n" + "".join(
        f"{v if isinstance(v, str) else ' / '.join(map(str, v)):>18}  {k}\n" for k, v in status.items()))
    print(f"{stamp}: {len(new)} new links, {len(entries)} fact-checks logged")


def verify():
    ok, path, digest = True, *read_head()
    while path:
        idx = ROOT / path
        got = sha256(idx.read_bytes())
        if got != digest:
            print(f"BROKEN CHAIN at {path}"); return False
        head, *hashes = idx.read_text().split("\n")[:-1]
        _, prev_path, prev_digest = head.split()
        lines = idx.with_suffix(".jsonl").read_text().split("\n")[:-1]
        for h, line in zip(hashes, lines, strict=True):
            obj = json.loads(line)
            if obj.get("tombstone") == h:
                continue
            if sha256(line.encode()) != h:
                print(f"BAD ENTRY in {path}: {h}"); ok = False
        print(f"ok {path} ({len(hashes)} entries)")
        path, digest = (None if prev_path == "-" else prev_path), prev_digest
    return ok


def redact(entry_hash, reason):
    """Replace one entry by a tombstone. Its hash stays in the .idx, so the
    stamps stay valid; the redaction itself is logged in state/redactions.txt."""
    for jl in LOG.rglob("*.jsonl"):
        lines = jl.read_text().split("\n")[:-1]
        for i, line in enumerate(lines):
            if sha256(line.encode()) == entry_hash:
                lines[i] = json.dumps({"tombstone": entry_hash, "reason": reason}, sort_keys=True)
                jl.write_text("\n".join(lines) + "\n")
                with open(STATE / "redactions.txt", "a") as f:
                    f.write(f"{datetime.now(timezone.utc).date()} {entry_hash} {reason}\n")
                print(f"redacted {entry_hash} in {jl.relative_to(ROOT)}"); return
    print("not found")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--verify"]:
        sys.exit(0 if verify() else 1)
    elif sys.argv[1:2] == ["--redact"] and len(sys.argv) >= 4:
        redact(sys.argv[2], " ".join(sys.argv[3:]))
    else:
        run()
