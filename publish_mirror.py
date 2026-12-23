import base64
import hashlib
import http.client
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


REPO = 'mefistifel/lynk900-public-updates'
LATEST = f'https://github.com/{REPO}/releases/latest/download/catalog.json'

ORIGIN = 'https://lynk900-dashboard.servequake.com'
CATALOG = '/lynk900/license/pay/apps/catalog.json'
UPDATES = '/lynk900/updates/'
WIDGET = 'ru.nikro.widgetsL900'
WIDGET_BASE = ORIGIN + '/lynk900/license/pay/apps/files/app1823266350bf/current/'
WIDGET_CERT = '9ebf0efafd80ca372cb22447d52fbc48556b5c42b4b1096e931b3bbda24fdaaa'
WIDGET_CERTS = frozenset((WIDGET_CERT, '3cc78a63fbe047f0b4eca93547f5a6371d0c35f0239e1b1ecc1ef4ec5d564f59'))
MAX_CATALOG = 1024 * 1024
KEY = Path(__file__).with_name('update-public-key.pem')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def decode(value):
    return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)


def verify(envelope):
    payload = decode(envelope['signed_payload'])
    signature = decode(envelope['signature'])
    with tempfile.TemporaryDirectory() as directory:
        sig = Path(directory) / 'signature'
        sig.write_bytes(signature)
        subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(KEY),
                        '-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:32',
                        '-signature', str(sig)], input=payload, stdout=subprocess.DEVNULL, check=True)
    return json.loads(payload)


def read_catalog():
    client = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(ORIGIN + CATALOG + '?version_labels=hash', headers={
        'Accept': 'application/json', 'Cache-Control': 'no-cache', 'User-Agent': 'LYNK900-Mirror/1.0',
    })
    with client.open(request, timeout=25) as response:
        data = response.read(MAX_CATALOG + 1)
    if not 0 < len(data) <= MAX_CATALOG:
        raise ValueError('Invalid catalog size')
    return data


def widget_apk(catalog, now, allow_expired):
    # Mirror only the public, owner-signed widget entry accepted by Installer.
    rows = [r for r in catalog['apps'] if r.get('package') == WIDGET
            and r.get('visible') is True and r.get('available') is True]
    if not rows:
        return None
    if len(rows) != 1:
        raise ValueError('Ambiguous public widget release')
    row = rows[0]
    release = verify(row['release'])
    version, code, size = row['version_name'], row['version_code'], row['size']
    if (release['purpose'] != 'lynk900-app-update' or release['package'] != WIDGET
            or row['handler'] != 'apk' or row['base'] != WIDGET_BASE
            or release['certificate_sha256'] not in WIDGET_CERTS
            or release['certificate_sha256'] not in row['certificates']
            or not 0 < release['issued_at'] <= now + 300000
            or release['expires_at'] <= release['issued_at']
            or (not allow_expired and release['expires_at'] <= now)
            or release['version_name'] != version or release['version_code'] != code
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._+#-]{0,79}', version)
            or type(code) is not int or not 0 < code < 2147483647
            or type(size) is not int or not 0 < size <= 300 * 1024 * 1024
            or len(row['files']) != 1 or len(release['files']) != 1):
        raise ValueError('Invalid widget publication')
    digest = release['files'][0]['sha256']
    if not re.fullmatch(r'[a-f0-9]{64}', digest):
        raise ValueError('Invalid widget digest')
    name = f'app-{code}-{digest[:16]}.apk'
    url = WIDGET_BASE + name
    expected = {'name': name, 'url': url, 'size': size, 'sha256': digest}
    for item in (row['files'][0], release['files'][0]):
        if any(item.get(k) != v for k, v in expected.items()):
            raise ValueError('Widget APK does not match signed catalog')
    entry = {'size': size, 'sha256': digest, 'version': version, 'code': code,
             'package': WIDGET, 'url': url}
    return name, entry, release['expires_at']


def validated_index(data, allow_expired=False):
    last_now = int(time.time() * 1000)
    catalog = verify(json.loads(data))
    if (catalog['purpose'] != 'lynk900-app-catalog' or catalog['schema'] != 1 or catalog['catalog_version'] != 2
            or not 0 < catalog['issued_at'] <= last_now + 300000
            or not allow_expired and catalog['expires_at'] <= last_now):
        raise ValueError('Catalog purpose or lifetime is invalid')
    dashboard = next(row for row in catalog['apps'] if row['id'] == 2)
    dashboard_release = verify(dashboard['release'])
    if (dashboard_release['purpose'] != 'lynk900-update'
            or not 0 < dashboard_release['issued_at'] <= last_now + 300000
            or not allow_expired and dashboard_release['expires_at'] <= last_now):
        raise ValueError('Dashboard release is expired or invalid')

    files = {}
    for row, release, package, prefix, version_key, code_key, size_limit in (
        (dashboard, dashboard_release, 'com.nikro.lynk900', 'lynk900-', 'version_name', 'version_code', 300),
        (catalog['self_update'], catalog['self_update']['release'], 'com.nikro.lynk900installer',
         'lynk900-installer-', 'version', 'versionCode', 16),
    ):
        version, code, size, digest = (release[key] for key in (version_key, code_key, 'size', 'sha256'))
        if (row['available'] is not True or row['package'] != package or release['package'] != package
                or row['version_name'] != version or row['version_code'] != code or row['size'] != size
                or not re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,8}){2}', version)
                or type(code) is not int or not 0 < code < 2147483647
                or type(size) is not int or not 0 < size <= size_limit * 1024 * 1024
                or not re.fullmatch(r'[a-f0-9]{64}', digest)):
            raise ValueError(f'Invalid publication for {package}')
        name = prefix + version + '.apk'
        url = ORIGIN + UPDATES + name
        expected = {'name': name, 'url': url, 'size': size, 'sha256': digest}
        if (release['url'] != url or len(row['files']) != 1
                or any(row['files'][0].get(key) != value for key, value in expected.items())):
            raise ValueError(f'Catalog release does not match its publicly declared APK for {package}')
        files[name] = {'size': size, 'sha256': digest, 'version': version, 'code': code, 'package': package}
    expiry = min(catalog['expires_at'], dashboard_release['expires_at'])
    widget = widget_apk(catalog, last_now, allow_expired)
    if widget is not None:
        name, entry, widget_expiry = widget
        files[name] = entry
        expiry = min(expiry, widget_expiry)
    return {'revision': catalog['revision'], 'snapshot': catalog['snapshot_id'], 'issued_at': catalog['issued_at'],
            'expires_at': expiry, 'files': files}


def gh(*args, allow_missing=False):
    result = subprocess.run(['gh', *args], capture_output=True, text=True, check=False)
    if result.returncode:
        if allow_missing and ('HTTP 404' in result.stderr or 'release not found' in result.stderr.lower()):
            return None
        raise RuntimeError(result.stderr.strip() or 'GitHub CLI failed')
    return result.stdout


def get_release(tag):
    value = gh('api', f'/repos/{REPO}/releases/tags/{tag}', allow_missing=True)
    if value:
        return json.loads(value)
    # A disconnected upload can leave a draft without a public tag.
    releases = json.loads(gh('api', f'/repos/{REPO}/releases?per_page=30'))
    return next((r for r in releases if r['draft'] and r['tag_name'] == tag), None)


def latest_catalog():
    if gh('api', f'/repos/{REPO}/releases/latest', allow_missing=True) is None:
        return None
    client = build_opener(ProxyHandler({}))
    with client.open(Request(LATEST, headers={'Cache-Control': 'no-cache'}), timeout=20) as response:
        data = response.read(MAX_CATALOG + 1)
    if not 0 < len(data) <= MAX_CATALOG:
        raise ValueError('Invalid published GitHub catalog size')
    return validated_index(data, allow_expired=True)


def has_asset(release, name, size, sha256):
    return release is not None and any(
        asset['name'] == name and asset['state'] == 'uploaded' and asset['size'] == size
        and asset.get('digest') == 'sha256:' + sha256 for asset in release['assets']
    )


def ensure_release(tag, file, size, sha256, title, latest, existing):
    if existing is not None and not existing['draft']:
        if not has_asset(existing, file.name, size, sha256):
            raise ValueError(f'Published asset differs from expected content: {file.name}')
        return
    if existing is None:
        gh('release', 'create', tag, '--repo', REPO, '--title', title, '--notes',
           'Verified public LYNK900 update mirror.', '--draft', '--latest=false')
    if not has_asset(existing, file.name, size, sha256):
        gh('release', 'upload', tag, str(file), '--repo', REPO, '--clobber')
    # Release metadata can lag a completed upload by a few seconds.
    for delay in (0, 2, 5, 10):
        time.sleep(delay)
        if has_asset(get_release(tag), file.name, size, sha256):
            break
    else:
        raise ValueError(f'GitHub upload verification failed: {file.name}')
    gh('release', 'edit', tag, '--repo', REPO, '--draft=false', '--latest=' + str(latest).lower())
    print(f'PUBLISHED {tag} {file.name}', flush=True)


MIRROR_CA = """-----BEGIN CERTIFICATE-----
MIIEOjCCAqKgAwIBAgIUcCgGzXzqS91J45+lleV4uBA2tH4wDQYJKoZIhvcNAQEL
BQAwIzEhMB8GA1UEAwwYTFlOSzkwMCBVcGRhdGUgTWlycm9yIENBMB4XDTI2MTEy
ODIyNTcxMloXDTM2MTEyNTIyNTcxMlowIzEhMB8GA1UEAwwYTFlOSzkwMCBVcGRh
dGUgTWlycm9yIENBMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAxs2y
G2VlVZC3D3Hxa87p88RU8AfceSnlEgunOe6E6MVTIyJWDNt9PGKCt82EVNQaL/6f
WZ155qKjKlCUC37dn0XEYoVRp/iKvfamtnpKgTzCWuAu25HC5qBF1YNv9YfqqryJ
Jrx5WdENwhhKsKmq//o+Bi2Yco2MCP+KHiUyg68EE1yAXgxHo5MIIAhP1m7tr0EF
d3GR/tLnCOf4D3GPIDuAqvD50b7VUWZMUKzyh1WO7zAHymV9+pC7HS/wr4f1v3CD
yDe2QhR9N6AWlpFSlDk3ZAUdPbSyDZt334iDQf3E3qrdzMXQmvk7eRbeMP7wNcZF
BVVeLI3s/RadWNcw1oDDl/FwCDJ8rMU692paTKXAEVrQHpA0de6D5nBjTri7f2qw
jhK/FH8hcUIQ/D2HgPITLoq2YSxhkCja6KZcyTkUWRlSM2o0l81X1Kq34MHugDCA
K/pUpOKiEChiwVYGXN2wQ1Sjmqta2cBs/BTBP/O1DVufV/kjh8HhYQ7g5VX/AgMB
AAGjZjBkMB8GA1UdIwQYMBaAFIhNAKK4ep2llO1h2wQvpI+fYpWgMBIGA1UdEwEB
/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSITQCiuHqdpZTt
YdsEL6SPn2KVoDANBgkqhkiG9w0BAQsFAAOCAYEADQgEd+1BG0q2tiQJ3tuKSnHS
8hDg9GNronxHt7ePzzOPXI/fDQEN/cIXqW7FHMSHf8C7j7S9jbd+XB0ij6sunhWb
5rJlBXzsmQiSZS9qi9wY+pvKfYVtQsRvUTBxNNXtrtadhemmGNmaM4VkECGahbyv
wvIOvNGwW/4dI7JdfgV6ZsEvymbNydlyFyFvqgNILM2QTWNM1asEC1SIy86ibVlo
D5m1+suOnOCCPMQE8X+aVSylpEQICkxjkos608d6sKob9xlZ5Gi5ZEqyWEXeo+wR
sd2OwSNoMJvJYwD/Qe6HUFIupCRW9dxDI36kDJO3sVIYoS8autAO4UaYRtr9/0G6
E4K+oOvfXnI0fs+2BUFoJwV510uJfOYTzuCUDEmlU8x4+U7xo9e8UQ0YtVFv7f39
Mm+U95lD6pPlg2zmARxSXr9RajU0sn98oAGWQbtwFOArX9XyMtMMR8bubaXTBekK
tWSmuCIWGfmA2avFcBNUZggl8tM9Dg0MnMO/bDwD
-----END CERTIFICATE-----
"""


def download_apk(file, entry):
    # No redirect or credential forwarding. Only the two client routes and signed paths.
    from concurrent.futures import ThreadPoolExecutor
    from urllib.parse import urlsplit
    from urllib.request import HTTPSHandler
    import ssl

    primary = entry.get('url', ORIGIN + UPDATES + file.name)
    if not primary.startswith(ORIGIN + '/') or urlsplit(primary).query:
        raise ValueError('Invalid origin')
    mirror = 'https://185.227.144.107:18498' + urlsplit(primary).path
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=MIRROR_CA)
    size = entry['size']
    chunk = 2 * 1024 * 1024
    deadline = time.monotonic() + 780

    # Resolve a short-lived URL once. Do not log the URL or follow redirects.
    disk = None
    try:
        broker = build_opener(ProxyHandler({}), NoRedirect())
        with broker.open(ORIGIN + '/lynk900/license/pay/apps/yandex-download?sha256=' + entry['sha256'], timeout=8) as r:
            link = json.loads(r.read(8192))
        parsed = urlsplit(link['url'])
        if link['ok'] and parsed.scheme == 'https' and parsed.netloc in (
                'mds.storage.yandex.net', 'downloader.disk.yandex.ru', 'downloader.dst.yandex.ru'):
            disk = link['url']
    except (OSError, KeyError, TypeError, ValueError, http.client.HTTPException):
        pass
    routes = (primary, mirror, disk) if disk else (primary, mirror)

    def part(lo):
        hi = min(size - 1, lo + chunk - 1)
        for attempt in range(6):
            if time.monotonic() >= deadline:
                break
            route = (attempt + lo // chunk) % len(routes)
            url = routes[route]
            client = build_opener(ProxyHandler({}), NoRedirect(),
                                  HTTPSHandler(context=context) if route == 1 else HTTPSHandler())
            request = Request(url, headers={'Range': f'bytes={lo}-{hi}', 'Accept-Encoding': 'identity'})
            try:
                with client.open(request, timeout=16) as response:
                    if (response.status != 206 or response.headers.get('Content-Range') != f'bytes {lo}-{hi}/{size}'
                            or response.headers.get('Content-Length') != str(hi - lo + 1)):
                        raise ValueError('Invalid byte range')
                    data = bytearray()
                    end = min(deadline, time.monotonic() + 50)
                    while len(data) < hi - lo + 1:
                        block = response.read1(min(65536, hi - lo + 1 - len(data)))
                        if not block or time.monotonic() >= end:
                            raise TimeoutError('Incomplete range')
                        data.extend(block)
                    return data
            except (OSError, ValueError, HTTPError, http.client.HTTPException) as e:
                print('RANGE_RETRY', file.name, lo, attempt + 1, type(e).__name__, flush=True)
                time.sleep(min(4, attempt + 1))
        raise RuntimeError(f'Could not copy {file.name} at offset {lo}')

    with file.open('wb') as out, ThreadPoolExecutor(max_workers=4) as pool:
        for data in pool.map(part, range(0, size, chunk)):
            out.write(data)
    with file.open('rb') as stream:
        if file.stat().st_size != entry['size'] or hashlib.file_digest(stream, 'sha256').hexdigest() != entry['sha256']:
            raise ValueError(f'Origin APK does not match the signed catalog: {file.name}')


def synchronized_catalog(index, previous):
    return (index['revision'] == previous['revision'] and index['files'] == previous['files']
            and index['snapshot'] == previous['snapshot']
            and index['issued_at'] - previous['issued_at'] < 2 * 3600 * 1000)


def origin_snapshot(previous):
    # The publisher can dispatch before the VPS has verified and activated the APKs.
    # Only wait on an unchanged dispatch. Scheduled repairs start immediately.
    wait = previous is not None and os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
    for attempt in range(41 if wait else 1):
        data = read_catalog()
        index = validated_index(data)
        if (not wait or not synchronized_catalog(index, previous)
                or attempt == 40):
            return data, index
        if attempt == 0:
            print('Waiting for signed VPS release after dispatch', flush=True)
        time.sleep(15)


def synchronize_once(wait=True):
    previous = latest_catalog()
    data, index = origin_snapshot(previous if wait else None)
    current = False
    if previous is not None:
        if index['revision'] < previous['revision'] or index['issued_at'] < previous['issued_at']:
            raise ValueError('Origin returned an older catalog')
        codes = {entry['package']: entry['code'] for entry in previous['files'].values()}
        if any(entry['code'] < codes.get(entry['package'], 0) for entry in index['files'].values()):
            raise ValueError('Origin returned a lower version code')
        if (synchronized_catalog(index, previous)
                and previous['expires_at'] > time.time() * 1000 + 8 * 3600 * 1000):
            # A matching catalog alone does not prove that the assets exist.
            current = True

    with tempfile.TemporaryDirectory(prefix='lynk900-mirror-') as tmp:
        directory = Path(tmp)
        for name, entry in index['files'].items():
            digest, size = entry['sha256'], entry['size']
            tag = 'apk-' + digest
            existing = get_release(tag)
            if existing is not None and not existing['draft'] and has_asset(existing, name, size, digest):
                continue
            file = directory / name
            if not has_asset(existing, name, size, digest):
                download_apk(file, entry)
            product = {WIDGET: 'Widgets', 'com.nikro.lynk900installer': 'Installer',
                       'com.nikro.lynk900': 'Dashboard'}[entry['package']]
            title = f"LYNK900 {product} {entry['version']}"
            ensure_release(tag, file, size, digest, title, False, existing)
        if current:
            print('CURRENT catalog and APKs verified', flush=True)
            return index
        if index['expires_at'] <= time.time() * 1000:
            raise ValueError('Catalog expired while uploading its APKs')
        manifest = directory / 'catalog.json'
        manifest.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        tag = 'catalog-' + digest
        ensure_release(tag, manifest, len(data), digest, 'LYNK900 signed catalog', True, get_release(tag))

        return index


def synchronize():
    # The origin only exposes a release after activation. Coalesce changes while copying.
    for cycle in range(3):
        synced = synchronize_once(wait=cycle == 0)
        active = validated_index(read_catalog())
        if not synchronized_catalog(active, synced):
            print('VPS switched during synchronization, checking the new publication', flush=True)
            continue
        for delay in (0, 5, 15, 30, 60):
            time.sleep(delay)
            mirrored = latest_catalog()
            if (mirrored and synchronized_catalog(active, mirrored)
                    and mirrored['expires_at'] > time.time() * 1000):
                for name, entry in mirrored['files'].items():
                    release = get_release('apk-' + entry['sha256'])
                    if (not release or release['draft']
                            or not has_asset(release, name, entry['size'], entry['sha256'])):
                        raise ValueError('Missing verified release asset: ' + name)
                print('CONFIRMED', sorted(mirrored['files']), flush=True)
                return
        raise RuntimeError('Latest GitHub catalog is not confirmed')
    raise RuntimeError('Origin changed repeatedly during publication')


if __name__ == '__main__':
    synchronize()


