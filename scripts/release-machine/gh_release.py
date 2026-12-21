#!/usr/bin/env python3
"""Move a release between GitHub and the release machine, which has no gh. The GitHub token arrives on stdin and is
never stored.

  gh_release.py download <run id> <dir>        unzip the build run's three unsigned-candidate artifacts into <dir>
  gh_release.py draft <tag> <notes.md> <run id> <files...>   draft release at the run's commit, upload the files;
      then publish it with the release workflow's publish stage (it signs SHA256SUMS)
"""
import json
from pathlib import Path
import shutil
import sys
import urllib.error
import urllib.request
import zipfile

REPO = 'https://api.github.com/repos/Shilmoon/elarni'
# What assemble.sh takes from a build run.
ARTIFACTS = {'unsigned-candidate-linux', 'unsigned-candidate-windows-2022', 'unsigned-candidate-provenance'}


class KeepRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def call(token, url, data=None, content_type='application/json'):
    request = urllib.request.Request(url, data=data, headers={
        'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': content_type})
    with urllib.request.urlopen(request, timeout=600) as response:
        body = response.read()
    return json.loads(body) if body else None


def fetch(token, url, archive):
    """Save an artifact's ZIP. The API answers with a redirect to signed storage, which rejects the GitHub token."""
    try:
        urllib.request.build_opener(KeepRedirect).open(
            urllib.request.Request(url, headers={'Authorization': f'Bearer {token}'}), timeout=60)
        raise RuntimeError('expected a redirect')
    except urllib.error.HTTPError as redirect:
        location = redirect.headers['Location']
        if redirect.code != 302 or not location:
            raise
    with urllib.request.urlopen(location, timeout=1800) as response, open(archive, 'wb') as out:
        shutil.copyfileobj(response, out, 1 << 20)


def download(token, run, target):
    """The folder appears only once every artifact is in it: a run cut short leaves nothing a next one would take."""
    target = Path(target)
    if target.exists():
        raise SystemExit(f'{target} exists')
    partial = target.with_name(target.name + '.partial')
    shutil.rmtree(partial, ignore_errors=True)
    partial.mkdir(parents=True)
    artifacts = [artifact for artifact in call(token, f'{REPO}/actions/runs/{run}/artifacts?per_page=100')['artifacts']
                 if artifact['name'] in ARTIFACTS]
    if missing := ARTIFACTS - {artifact['name'] for artifact in artifacts}:
        raise SystemExit(f'run {run} does not have {", ".join(sorted(missing))}')
    for artifact in artifacts:
        archive = partial / (artifact['name'] + '.zip')
        fetch(token, artifact['archive_download_url'], archive)
        with zipfile.ZipFile(archive) as package:
            package.extractall(partial / artifact['name'])
        archive.unlink()
        print('downloaded', artifact['name'], artifact['size_in_bytes'])
    partial.rename(target)


def draft(token, tag, notes, run, files):
    commit = call(token, f'{REPO}/actions/runs/{run}')['head_sha']
    release = call(token, f'{REPO}/releases', json.dumps({
        'tag_name': tag, 'target_commitish': commit, 'name': f"Elarni {tag.removeprefix('v')}",
        'body': Path(notes).read_text(encoding='utf-8'), 'draft': True, 'prerelease': False}).encode())
    upload = release['upload_url'].split('{')[0]
    for path in map(Path, files):
        asset = call(token, f'{upload}?name={path.name}', path.read_bytes(), content_type='application/octet-stream')
        if asset['size'] != path.stat().st_size:
            raise SystemExit(f'{path}: GitHub holds {asset["size"]} bytes')
        print('uploaded', path.name, asset['size'])
    print(release['html_url'], 'draft at', commit)


def main():
    arguments = sys.argv[1:]
    if not (arguments[:1] == ['download'] and len(arguments) == 3 or arguments[:1] == ['draft'] and len(arguments) >= 5):
        sys.exit(__doc__)
    token = sys.stdin.readline().strip()
    if not token:
        sys.exit('token expected on stdin')
    if arguments[0] == 'download':
        download(token, *arguments[1:])
    else:
        draft(token, *arguments[1:4], arguments[4:])


if __name__ == '__main__':
    main()
