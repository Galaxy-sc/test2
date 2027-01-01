"""Collect verified OWASP contributions and issue a certificate record.

Reads the same environment as the GitHub Actions workflow:

    USER_INPUT       GitHub login from the OAuth callback
    USER_ID          GitHub numeric id from the OAuth callback
    REAL_NAME_INPUT  Display name requested by the user
    GH_TOKEN         GitHub OAuth token of the requesting user

Reads config/external-repos.json (when present) and writes either
db_branch/certs/<USER_ID>.json (success) or db_branch/attempts/<USER_ID>.json
(failure). Exits non-zero on failure, like the previous inline workflow
script.

The scan uses four sources, all checked against the authenticated identity:

1. REST commit search: commits across tracked OWASP orgs/repos that mention
   the login or the requested name (finds squashed and co-authored commits).
2. GraphQL contributionsCollection: repositories with commits on the default
   branch, per calendar year.
3. GraphQL default-branch history filtered by author id: exact line counts
   and commit dates for every direct commit by the user.
4. GraphQL commit lookup for search hits not already seen: verifies the user
   via GitHub's native author/co-author resolution (`Commit.authors`) and,
   for Signed-off-by trailers, via email ownership.

Every API failure is retried. If a phase still fails, the run stops with an
error record instead of issuing a certificate with silently missing data.
"""

import concurrent.futures
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ORG_NAMES = ['OWASP', 'GenAI-Security-Project']

# Search API calls (commit search and user search) share 30 requests/minute.
# On a rate limit, wait as long as GitHub asks instead of guessing.
SEARCH_BATCH_SIZE = 25
SEARCH_MAX_PAGES = 10
SEARCH_MAX_RETRIES = 5
SEARCH_MAX_WORKERS = 6

# GraphQL has a 5000 points/hour budget. Keep concurrency modest so the
# secondary (abuse) limits are not triggered.
GRAPHQL_MAX_RETRIES = 4
GRAPHQL_MAX_WORKERS = 12
RESOLVE_CHUNK_SIZE = 100

HTTP_TIMEOUT_SECONDS = 30


class ScanError(Exception):
    """A failure that must stop the scan instead of issuing a wrong record."""


def rate_limit_wait(err, attempt):
    h = err.headers or {}
    retry_after = h.get('Retry-After', '')
    if retry_after.isdigit():
        return min(int(retry_after) + 1, 65)
    reset = h.get('X-RateLimit-Reset', '')
    if h.get('X-RateLimit-Remaining') == '0' and reset.isdigit():
        return min(max(int(reset) - time.time() + 1, 1), 65)
    return min(3 * (2 ** attempt), 60)


def main():
    now = time.time()
    started = time.time()

    def mark(msg):
        print(f"{msg} [t={time.time() - started:.1f}s]", flush=True)
    user = os.environ.get('USER_INPUT', '')
    user_id = os.environ.get('USER_ID', '')
    raw_name = os.environ.get('REAL_NAME_INPUT', '').strip()
    gh_token = os.environ.get('GH_TOKEN', '')

    # Official OWASP projects hosted outside the core orgs, synced from the
    # OWASP Project Inventory by scripts/sync_external_repos.py.
    EXTERNAL_ORGS, EXTERNAL_REPOS = [], []
    try:
        with open("config/external-repos.json", "r", encoding="utf-8") as f:
            _ext = json.load(f)
        EXTERNAL_ORGS = [o["owner"] for o in _ext.get("orgs", []) if o.get("owner")]
        EXTERNAL_REPOS = [r["repo"] for r in _ext.get("repos", []) if "/" in r.get("repo", "")]
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"::warning::Could not load config/external-repos.json, using core orgs only: {e}")

    ORG_SET = {o.upper() for o in ORG_NAMES}
    TRACKED_ORG_SET = ORG_SET | {o.upper() for o in EXTERNAL_ORGS}
    TRACKED_REPO_SET = {r.upper() for r in EXTERNAL_REPOS}

    def is_tracked(repo_full):
        owner = repo_full.split('/', 1)[0].upper()
        return owner in TRACKED_ORG_SET or repo_full.upper() in TRACKED_REPO_SET

    # Commit search ORs stacked org:/repo: qualifiers, so external targets
    # are searched in batches to stay within query length limits.
    EXTERNAL_QUALIFIERS = [f"org:{o}" for o in EXTERNAL_ORGS] + [f"repo:{r}" for r in EXTERNAL_REPOS]

    cooldown_seconds = 86400

    cert_path = f"db_branch/certs/{user_id}.json"
    attempt_path = f"db_branch/attempts/{user_id}.json"

    def abort_with_error(msg, apply_limit=False):
        print(f"::error::{msg}")
        os.makedirs("db_branch/attempts", exist_ok=True)
        with open(attempt_path, "w", encoding="utf-8") as f:
            json.dump({
                "last_attempt": int(now),
                "status": "error",
                "message": str(msg),
                "apply_limit": apply_limit
            }, f)
        sys.exit(1)

    try:
        last_time = 0
        if os.path.exists(cert_path):
            with open(cert_path, "r", encoding="utf-8") as f:
                try: last_time = max(last_time, json.load(f).get("last_issued", 0))
                except: pass

        if os.path.exists(attempt_path):
            with open(attempt_path, "r", encoding="utf-8") as f:
                try:
                    att_data = json.load(f)
                    if att_data.get("apply_limit") is True or "No verified commits" in att_data.get("message", ""):
                        last_time = max(last_time, att_data.get("last_attempt", 0))
                except: pass

        if cooldown_seconds > 0 and last_time > 0 and (now - last_time) < cooldown_seconds:
            abort_with_error("Rate Limit Exceeded. Cooldown active.", apply_limit=True)

        if raw_name and (len(raw_name) < 2 or len(raw_name) > 30):
            abort_with_error("Input Error: Name must be between 2 and 30 characters.")
        if re.search(r'[^\w\s.\-]', raw_name):
            abort_with_error("Input Error: Name contains restricted characters.")

        real_name = raw_name if raw_name else user

        headers = {
            'Authorization': f'Bearer {gh_token}',
            'Content-Type': 'application/json',
            'User-Agent': 'OWASP-CRT-GraphQL-Turbo'
        }

        def run_graphql(query, variables=None, max_retries=GRAPHQL_MAX_RETRIES):
            payload = json.dumps({'query': query, 'variables': variables or {}}).encode('utf-8')
            last_error = None
            for attempt in range(max_retries):
                req = urllib.request.Request('https://api.github.com/graphql', data=payload, headers=headers)
                try:
                    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:
                        result = json.loads(response.read().decode())
                    if 'errors' in result:
                        err_str = str(result['errors'])
                        low = err_str.lower()
                        if ('timeout' in low or '502' in low or 'rate limit' in low or 'something went wrong' in low) \
                                and attempt < max_retries - 1:
                            time.sleep(2 ** (attempt + 1))
                            continue
                        raise ScanError(f"GraphQL Error: {err_str}")
                    return result
                except urllib.error.HTTPError as e:
                    last_error = f"GraphQL Connection Error: HTTP {e.code}"
                    h = e.headers or {}
                    body = ''
                    try:
                        body = e.read().decode('utf-8', 'ignore')[:500]
                    except Exception:
                        pass
                    is_rate_limit = (
                        e.code == 429
                        or (e.code == 403 and (
                            h.get('X-RateLimit-Remaining') == '0'
                            or h.get('Retry-After', '').isdigit()
                            or 'rate limit' in body.lower()
                        ))
                    )
                    if is_rate_limit and attempt < max_retries - 1:
                        wait = rate_limit_wait(e, attempt + 1)
                        time.sleep(wait)
                        continue
                    if e.code in (500, 502, 503, 504) and attempt < max_retries - 1:
                        time.sleep(2 ** (attempt + 1))
                        continue
                    raise ScanError(last_error)
                except urllib.error.URLError as e:
                    last_error = f"GraphQL Connection Error: {e}"
                    if attempt < max_retries - 1:
                        time.sleep(2 ** (attempt + 1))
                        continue
                    raise ScanError(last_error)
                except ValueError as e:
                    last_error = f"GraphQL Connection Error: invalid JSON ({e})"
                    if attempt < max_retries - 1:
                        time.sleep(2 ** (attempt + 1))
                        continue
                    raise ScanError(last_error)
            raise ScanError(last_error or "GraphQL request failed")

        mark("[*] Fetching the identity bound to the OAuth token...")
        try:
            viewer_req = urllib.request.Request('https://api.github.com/user', headers=headers)
            with urllib.request.urlopen(viewer_req, timeout=HTTP_TIMEOUT_SECONDS) as response:
                viewer = json.loads(response.read().decode())
        except Exception as e:
            abort_with_error(f"Authenticated GitHub user could not be resolved: {e}")

        if str(viewer.get('id', '')) != user_id:
            abort_with_error("Authenticated GitHub identity does not match the certificate subject.")

        # Use identity data returned for the bearer token, not a second
        # lookup by mutable username. A GitHub login can change or be
        # reassigned while this workflow is waiting to start.
        user = viewer.get('login', '')
        graphql_author_id = viewer.get('node_id', '')
        github_real_name = viewer.get('name') or ''
        created_at = viewer.get('created_at', '')

        if not user or not graphql_author_id or not created_at:
            abort_with_error("Authenticated GitHub identity response is incomplete.")

        unique_commits = {}
        target_repos_dict = {}
        commits_to_fetch = set()

        # Pre-populate trusted emails cache with GitHub's noreply forms
        # (current and legacy) and the public profile email.
        verified_emails_cache = {
            f"{user_id}+{user.lower()}@users.noreply.github.com": True,
            f"{user.lower()}@users.noreply.github.com": True,
        }
        viewer_email = (viewer.get('email') or '').strip().lower()
        if viewer_email and '@' in viewer_email:
            verified_emails_cache[viewer_email] = True

        # ==========================================
        # Phase 1: REST commit search (starts first, runs during Phases 2-3)
        # ==========================================
        mark("[*] Phase 1: Fast Threaded REST Search (Squashed/Co-authored)...")
        search_headers = headers.copy()
        search_headers['Accept'] = 'application/vnd.github+json'

        # GitHub commit search rejects qualifier-only queries ("Search text is
        # required when searching commits"), so author:-only queries always
        # fail with HTTP 422 and are not sent. Direct commits are covered by
        # Phase 3 instead. Text queries find squashed/co-authored commits.
        # OWASP and GenAI-Security-Project are organizations, so only the
        # org: qualifier applies.
        queries_to_run = set()
        for org in ORG_NAMES:
            queries_to_run.add(f'"{user}" org:{org}')
            if raw_name and raw_name.lower() != user.lower():
                queries_to_run.add(f'"{raw_name}" org:{org}')

        for i in range(0, len(EXTERNAL_QUALIFIERS), SEARCH_BATCH_SIZE):
            batch = ' '.join(EXTERNAL_QUALIFIERS[i:i + SEARCH_BATCH_SIZE])
            queries_to_run.add(f'"{user}" {batch}')
            if raw_name and raw_name.lower() != user.lower():
                queries_to_run.add(f'"{raw_name}" {batch}')

        def search_request(search_url):
            """Run one search request. Rate limits bubble up to the caller."""
            last_error = None
            for attempt in range(GRAPHQL_MAX_RETRIES):
                req = urllib.request.Request(search_url, headers=search_headers)
                try:
                    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:
                        return json.loads(response.read().decode())
                except urllib.error.HTTPError as e:
                    if e.code in (403, 429):
                        raise
                    if e.code == 422:
                        # Invalid or unsupported query: GitHub has no results.
                        return None
                    last_error = f"HTTP {e.code}"
                    if e.code in (500, 502, 503, 504) and attempt < GRAPHQL_MAX_RETRIES - 1:
                        time.sleep(2 ** (attempt + 1))
                        continue
                    raise ScanError(f"Search request failed: {last_error}")
                except Exception as e:
                    last_error = str(e)
                    if attempt < GRAPHQL_MAX_RETRIES - 1:
                        time.sleep(2 ** (attempt + 1))
                        continue
            raise ScanError(f"Search request failed: {last_error}")

        def search_rest_query(q_str):
            local_commits = set()
            local_repos = {}
            page = 1
            rate_limit_retries = 0
            while page <= SEARCH_MAX_PAGES:
                encoded_query = urllib.parse.quote(q_str)
                search_url = f"https://api.github.com/search/commits?q={encoded_query}&per_page=100&page={page}"
                try:
                    result = search_request(search_url)
                except urllib.error.HTTPError as e:
                    # Retry the same page on rate limiting instead of skipping it.
                    if e.code in (403, 429) and rate_limit_retries < SEARCH_MAX_RETRIES:
                        rate_limit_retries += 1
                        time.sleep(rate_limit_wait(e, rate_limit_retries))
                        continue
                    raise ScanError(f"Search API rate limit could not be cleared (HTTP {e.code})")
                if result is None:
                    break
                items = result.get('items', [])
                for item in items:
                    sha = item['sha']
                    repo_full = item['repository']['full_name']
                    owner, repo_name = repo_full.split('/')
                    if not is_tracked(repo_full):
                        continue
                    # Register the repo so Phase 3b can scan its full history.
                    local_repos[repo_full] = {"owner": owner, "name": repo_name}
                    # The commit can only verify if the user is the linked
                    # author or if a Co-authored-by / Signed-off-by trailer
                    # exists. Message-only mentions of a popular login would
                    # otherwise cost GraphQL calls for nothing.
                    item_author = item.get('author') or {}
                    author_matches = (
                        str(item_author.get('id', '')) == str(user_id)
                        or (item_author.get('login') or '').lower() == user.lower()
                    )
                    message = ((item.get('commit') or {}).get('message') or '').lower()
                    if author_matches or 'co-authored-by:' in message or 'signed-off-by:' in message:
                        local_commits.add((owner, repo_name, sha))
                if len(items) < 100:
                    break
                page += 1
            return local_commits, local_repos

        search_executor = concurrent.futures.ThreadPoolExecutor(max_workers=SEARCH_MAX_WORKERS)
        search_futures = [search_executor.submit(search_rest_query, q) for q in queries_to_run]

        # ==========================================
        # Phase 2: Graph & Events (Batched)
        # ==========================================
        mark("[*] Phase 2: Graph Batched Scanning...")
        start_year = int(created_at[:4])
        current_year = int(time.strftime("%Y"))
        years = list(range(start_year, current_year + 1))

        graph_query_parts = []
        year_chunks = [years[i:i + 5] for i in range(0, len(years), 5)]

        def fetch_contribution_repos(chunk):
            query_parts = []
            for y in chunk:
                query_parts.append(
                    f'y{y}: contributionsCollection(from: "{y}-01-01T00:00:00Z", to: "{y}-12-31T23:59:59Z") '
                    f'{{ commitContributionsByRepository(maxRepositories: 100) '
                    f'{{ repository {{ nameWithOwner owner {{ login }} name }} }} }}'
                )
            graph_query = (
                f"query($authorId: ID!) {{ node(id: $authorId) {{ ... on User {{ "
                f"{' '.join(query_parts)} }} }} }}"
            )
            graph_res = run_graphql(graph_query, {"authorId": graphql_author_id})
            found = {}
            user_data = graph_res.get('data', {}).get('node', {}) or {}
            for y in chunk:
                collection = user_data.get(f'y{y}', {}) or {}
                for contrib in collection.get('commitContributionsByRepository', []) or []:
                    repo_node = contrib.get('repository')
                    if repo_node and is_tracked(repo_node['nameWithOwner']):
                        found[repo_node['nameWithOwner']] = {
                            "owner": repo_node['owner']['login'],
                            "name": repo_node['name']
                        }
            return found

        def fetch_events_repos():
            events_url = f"https://api.github.com/users/{user}/events?per_page=100"
            found = {}
            try:
                req = urllib.request.Request(events_url, headers=headers)
                with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:
                    events = json.loads(response.read().decode())
                for event in events:
                    if event.get('type') in ['PushEvent', 'PullRequestEvent', 'IssuesEvent']:
                        repo_full = event['repo']['name']
                        owner, name = repo_full.split('/')
                        if is_tracked(repo_full):
                            found[repo_full] = {"owner": owner, "name": name}
            except Exception as e:
                # Events are an optional discovery source; commits are still
                # found through contributions, search, and history.
                print(f"::warning::Could not read user events: {e}")
            return found

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            contribution_futures = [executor.submit(fetch_contribution_repos, c) for c in year_chunks]
            events_future = executor.submit(fetch_events_repos)
            for f in contribution_futures:
                target_repos_dict.update(f.result())
            target_repos_dict.update(events_future.result())

        # ==========================================
        # Phase 3: Fetch Primary History (Threaded)
        # ==========================================
        mark("[*] Phase 3: Parallel Default Branch History Sync...")
        commit_query = """
        query($owner: String!, $name: String!, $authorId: ID!, $cursor: String) {
          repository(owner: $owner, name: $name) {
            defaultBranchRef {
              target { ... on Commit { history(author: { id: $authorId }, first: 100, after: $cursor) {
                pageInfo { hasNextPage endCursor }
                edges { node { oid additions deletions committedDate author { email } } }
              }}}
            }
          }
        }
        """

        def fetch_history(repo_full, repo):
            local_c = {}
            cursor = None
            while True:
                c_res = run_graphql(commit_query, {
                    "owner": repo['owner'], "name": repo['name'],
                    "authorId": graphql_author_id, "cursor": cursor
                })
                repo_node = c_res.get('data', {}).get('repository') or {}
                branch_ref = repo_node.get('defaultBranchRef') or {}
                history = (branch_ref.get('target') or {}).get('history') or {}

                for edge in history.get('edges', []):
                    c = edge['node']

                    # Extract known verified emails directly from GitHub's native metadata (Zero API overhead)
                    if c.get('author') and c['author'].get('email'):
                        verified_emails_cache[c['author']['email'].lower()] = True

                    local_c[c['oid']] = {
                        'repo': repo_full, 'added': c['additions'], 'removed': c['deletions'],
                        'date': c['committedDate'], 'type': 'Direct'
                    }
                if history.get('pageInfo', {}).get('hasNextPage'):
                    cursor = history['pageInfo']['endCursor']
                else:
                    break
            return repo_full, local_c

        def sync_history(repos_dict):
            if not repos_dict:
                return
            with concurrent.futures.ThreadPoolExecutor(max_workers=GRAPHQL_MAX_WORKERS) as executor:
                futures = [executor.submit(fetch_history, k, v) for k, v in repos_dict.items()]
                for f in concurrent.futures.as_completed(futures):
                    repo_full, lc = f.result()
                    unique_commits.update(lc)

        # Start history sync for the repos discovered so far while Phase 1
        # searches are still running.
        synced_repos = dict(target_repos_dict)
        sync_history(synced_repos)

        # Collect Phase 1 results (already running in the background).
        try:
            for f in concurrent.futures.as_completed(search_futures):
                c, r = f.result()
                commits_to_fetch.update(c)
                target_repos_dict.update(r)
        finally:
            search_executor.shutdown(wait=False)

        # Search can discover repos that Phase 2 did not list. Sync their
        # default-branch history too, so the result matches a full per-repo
        # history scan.
        new_repos = {k: v for k, v in target_repos_dict.items() if k not in synced_repos}
        if new_repos:
            mark(f"[*] Phase 3b: History sync for {len(new_repos)} search-discovered repos...")
            sync_history(new_repos)

        # ==========================================
        # Phase 4: Resolving Deep Search (Threaded)
        # ==========================================
        mark("[*] Phase 4: Parallel Resolution of Squashed/Co-authored...")

        def is_email_owned_by_user(email, expected_author_id):
            email = email.lower().strip()
            if not email or "@" not in email:
                return False
            if email in verified_emails_cache:
                return verified_emails_cache[email]

            # Fallback to slow API ONLY if email was never used in Phase 3
            search_url = f"https://api.github.com/search/users?q={urllib.parse.quote(email)}"
            for attempt in range(1, SEARCH_MAX_RETRIES + 2):
                try:
                    req = urllib.request.Request(search_url, headers=search_headers)
                    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:
                        res = json.loads(response.read().decode())
                    is_owner = any(
                        item.get('node_id') == expected_author_id
                        for item in res.get('items', [])
                    )
                    verified_emails_cache[email] = is_owner
                    return is_owner
                except urllib.error.HTTPError as e:
                    if e.code in (403, 429) and attempt <= SEARCH_MAX_RETRIES:
                        time.sleep(rate_limit_wait(e, attempt))
                        continue
                    if e.code == 422:
                        return False
                    raise ScanError(f"Email ownership lookup failed: HTTP {e.code}")
                except Exception as e:
                    if attempt <= SEARCH_MAX_RETRIES:
                        time.sleep(2 ** attempt)
                        continue
                    raise ScanError(f"Email ownership lookup failed: {e}")
            raise ScanError("Email ownership lookup failed: rate limit could not be cleared")

        commits_by_repo = {}
        for owner, repo_name, sha in commits_to_fetch:
            if sha in unique_commits:
                continue
            repo_full = f"{owner}/{repo_name}"
            if repo_full not in commits_by_repo:
                commits_by_repo[repo_full] = []
            commits_by_repo[repo_full].append(sha)

        chunks_to_process = []
        for repo_full, shas in commits_by_repo.items():
            owner, repo_name = repo_full.split('/')
            for i in range(0, len(shas), RESOLVE_CHUNK_SIZE):
                chunks_to_process.append((owner, repo_name, shas[i:i + RESOLVE_CHUNK_SIZE]))

        def resolve_chunk(owner, repo_name, chunk):
            local_c = {}
            query_parts = []
            for idx, sha in enumerate(chunk):
                query_parts.append(
                    f'c{idx}: object(oid: "{sha}") {{ ... on Commit {{ oid additions deletions committedDate message '
                    f'authors(first: 10) {{ edges {{ node {{ name email user {{ id login }} }} }} }} }} }}'
                )

            gql_query = f'query {{ repository(owner: "{owner}", name: "{repo_name}") {{ {" ".join(query_parts)} }} }}'
            res = run_graphql(gql_query)
            repo_data = res.get('data', {}).get('repository') or {}

            for idx, sha in enumerate(chunk):
                c = repo_data.get(f"c{idx}")
                if not c:
                    continue

                is_verified = False

                # 1. Strict validation via GitHub's native author resolution.
                # GitHub includes Co-authored-by trailers in Commit.authors and
                # resolves each author to a GitHub user.
                author_nodes = [
                    a_edge.get('node', {})
                    for a_edge in (c.get('authors') or {}).get('edges', []) or []
                ]
                for node in author_nodes:
                    a_user = node.get('user')
                    if a_user and a_user.get('id') == graphql_author_id:
                        is_verified = True
                        break
                    a_email = (node.get('email') or '').lower().strip()
                    if a_email and a_email in verified_emails_cache and verified_emails_cache[a_email]:
                        is_verified = True
                        break

                # 2. Strict validation for Signed-off-by (Cache-first approach).
                # Co-authored-by is already covered by Commit.authors above.
                if not is_verified:
                    msg = (c.get('message') or '').lower()

                    if "signed-off-by:" in msg:
                        for line in msg.split('\n'):
                            line = line.strip()
                            if line.startswith("signed-off-by:"):
                                email_match = re.search(r'<([^>]+)>', line)
                                if email_match:
                                    extracted_email = email_match.group(1)
                                    if is_email_owned_by_user(extracted_email, graphql_author_id):
                                        is_verified = True
                                        break

                if is_verified:
                    local_c[sha] = {
                        'repo': f"{owner}/{repo_name}", 'added': c.get('additions', 0),
                        'removed': c.get('deletions', 0), 'date': c.get('committedDate', ''),
                        'type': 'Resolved'
                    }
            return local_c

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(resolve_chunk, o, r, c) for o, r, c in chunks_to_process]
            for f in concurrent.futures.as_completed(futures):
                rescued = f.result()
                unique_commits.update(rescued)

        total_commits = len(unique_commits)

        if total_commits == 0:
            abort_with_error(
                "No verified commits found in OWASP project repositories "
                "(including GenAI Security Project and external OWASP projects).",
                apply_limit=True
            )

        total_added = sum(c['added'] for c in unique_commits.values())
        total_removed = sum(c['removed'] for c in unique_commits.values())

        raw_total = total_added + total_removed
        first_commit_date = min(c['date'] for c in unique_commits.values())
        first_commit_display = first_commit_date.split('T')[0] if first_commit_date else "N/A"

        P99_ADD = 290764.32000000024
        P99_DEL = 130211.56000000004
        P99_CMT = 536.5200000000004
        OUTLIER_UPPER = 17.980652793952775

        SILVER_THRESHOLD = 0.000818
        GOLD_THRESHOLD = 0.006063

        log_raw = math.log1p(raw_total)

        if log_raw > OUTLIER_UPPER:
            tier = "Gold"
            final_score = "Exceptional"
        else:
            add_norm = min(total_added / P99_ADD, 1.0) if P99_ADD > 0 else 0
            del_norm = min(total_removed / P99_DEL, 1.0) if P99_DEL > 0 else 0
            cmt_norm = min(total_commits / P99_CMT, 1.0) if P99_CMT > 0 else 0

            score = (add_norm * 0.50) + (del_norm * 0.40) + (cmt_norm * 0.10)
            final_score = f"{score:.6f}"

            if score >= GOLD_THRESHOLD: tier = "Gold"
            elif score >= SILVER_THRESHOLD: tier = "Silver"
            else: tier = "Bronze"

        repo_stats = {}
        for sha, data in unique_commits.items():
            r_name = data['repo']
            if r_name not in repo_stats:
                repo_stats[r_name] = {'commits': 0, 'added': 0, 'removed': 0}

            repo_stats[r_name]['commits'] += 1
            repo_stats[r_name]['added'] += data['added']
            repo_stats[r_name]['removed'] += data['removed']

        total_projects = len(repo_stats)
        repo_list = list(repo_stats.keys())

        if os.path.exists(attempt_path):
            try: os.remove(attempt_path)
            except: pass

        cert_id = user_id

        payload = {
            "id": cert_id,
            "user": user,
            "real_name": real_name,
            "tier": tier,
            "score": final_score,
            "last_issued": int(now),
            "stats": {
                "first_commit_date": first_commit_display,
                "merged_commits": str(total_commits),
                "project_count": str(total_projects),
                "lines_added": str(total_added),
                "lines_removed": str(total_removed),
                "repositories": repo_list
            }
        }

        os.makedirs("db_branch/certs", exist_ok=True)
        file_path = f"db_branch/certs/{cert_id}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)

        print(f"[*] Process complete in {time.time() - started:.1f}s. Certificate updated for {user}.")
    except SystemExit:
        raise
    except Exception as e:
        abort_with_error(f"Internal Processing Error: {str(e)}")


if __name__ == "__main__":
    main()
