"""Emit revision-bound pilot evidence, without PR text or crediting check conclusions."""
import argparse
import json
import re
import subprocess


def pages(path):
    result = subprocess.check_output(["gh", "api", "--paginate", "--slurp", path])
    return [item for page in json.loads(result) for item in page]


def collect(repo, number, review_bot=None):
    url = f"repos/{repo}"
    pr = json.loads(subprocess.check_output(["gh", "api", f"{url}/pulls/{number}"]))
    trusted_bots = {"github-actions[bot]"} | ({review_bot} if review_bot else set())
    rows = []
    for review in pages(f"{url}/pulls/{number}/reviews?per_page=100"):
        user = review.get("user") or {}
        if user.get("type") != "Bot" or review["state"] in ("PENDING", "DISMISSED"):
            continue
        if (
            user.get("login") == "copilot-pull-request-reviewer[bot]"
            and review["state"] == "COMMENTED"
            and re.match(r"^Copilot was unable to review this pull request\b", (review.get("body") or "").strip(), re.I)
        ):
            continue
        rows.append(dict(actor=user["login"], head=review["commit_id"], id=review["id"],
                         submitted=review["submitted_at"], state=review["state"]))
    for comment in pages(f"{url}/issues/{number}/comments?per_page=100"):
        if (comment.get("user") or {}).get("login") not in trusted_bots:
            continue
        body = (comment.get("body") or "").replace("\r\n", "\n")
        match = re.search(r'<!-- pr-review-(meta|advisory) (\{[^\n]*\}) -->\s*$', body)
        if not match or not body.startswith("<h3>Code Review Summary</h3>"):
            continue
        meta = json.loads(match[2])
        prov_match = re.search(
            r'\n<!-- pr-review-provenance:v1 (\{[^\n]*\}) -->\n<!-- pr-review-(?:meta|advisory) \{[^\n]*\} -->\s*$',
            body,
        )
        trigger = None
        if prov_match:
            try:
                trigger = json.loads(prov_match[1]).get("trigger")
            except json.JSONDecodeError:
                trigger = None
        row = dict(actor="custom", head=meta["head"], id=comment["id"],
                   advisory=match[1] == "advisory", base=meta.get("base"), baseSha=meta.get("baseSha"),
                   submitted=comment["created_at"], model=meta.get("succeededModel"),
                   state=meta["verdict"])
        if trigger:
            row["trigger"] = trigger
        rows.append(row)
    for row in rows:
        row["current"] = row["head"] == pr["head"]["sha"]
        if row["current"] and row["actor"] == "custom":
            row["current"] = (row["base"] == pr["base"]["ref"] and row["baseSha"] == pr["base"]["sha"]
                              if row["base"] and row["baseSha"] else None)
    return dict(repo=repo, number=number, head=pr["head"]["sha"],
                labels=[l["name"] for l in pr["labels"] if l["name"].startswith("reviewer:")],
                evidence=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo")
    parser.add_argument("number", type=int)
    parser.add_argument("--review-bot", default=None, help="Optional central GitHub App bot login (e.g. mv2sa-pr-reviewer[bot])")
    args = parser.parse_args()
    if not re.fullmatch(r"mv2sa/[a-zA-Z0-9_.-]+", args.repo) or args.repo.endswith(("/.", "/..")) or args.number < 1:
        parser.error("Expected mv2sa/repository and a positive PR number")
    print(json.dumps(collect(args.repo, args.number, review_bot=args.review_bot), indent=2))
