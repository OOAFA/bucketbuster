# BucketBuster

Cloud object-storage exposure scanner and read-only storage CLI for authorized
security testing, bug bounty work, and infrastructure you own.

BucketBuster checks candidate bucket names against public endpoints for
Yandex Cloud, VK Cloud, Selectel, SberCloud, Alibaba OSS, Tencent COS,
Huawei OBS, Baidu BOS, and China Mobile Cloud EOS. It can identify publicly listable buckets, match
certificate-related object names, and optionally download publicly accessible
objects over HTTP GET. Storage commands also support authenticated listings,
downloads, metadata, and signed URLs using each provider's native credentials.

> **Authorization required:** Use this tool only against assets you own or
> have explicit permission to test. Scanning or downloading data from
> third-party buckets may be illegal. You are responsible for complying with
> applicable laws, contracts, bug-bounty rules, and provider policies.

## Features

- Probes virtual-hosted and path-style endpoints for supported providers.
- Optional passive DNS resolution before HTTP probing.
- Parallel scanning with configurable worker count and request delay.
- Detects certificate-related names and filters scan downloads by extension or
	name/path pattern.
- Supports EOS-style storage commands across all nine providers.
- Reports anonymous exposure separately from authenticated listing access.
- Streams findings to JSON and CSV reports.
- Optionally downloads objects from public listings without credentials.
- Validates bucket hostnames, supports IDNA/Punycode names, and limits each
	download to 25 MiB.
- Blocks private-key containers by default.

## Requirements

- Python 3.9 or newer recommended.
- Network access to the endpoints being tested.
- A wordlist containing candidate bucket names, one per line, for `scan` only.

## Installation

```bash
git clone <repository-url>
cd bucketbuster
python -m venv .venv
```

Activate the virtual environment:

```bash
# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Quick Start

Create a wordlist such as `buckets.txt`:

```text
example-company
example-company-backup
example-company-documents
```

Run the default provider set, Yandex Cloud and VK Cloud:

```bash
python bucketbuster.py scan --wordlist buckets.txt
```

The scanner reports HTTP 200 responses, public listings, matching object
names, and access-denied endpoints that appear to exist. A 404 response is
ignored.

**CLI change:** A command is now required. Existing invocations beginning with
`python bucketbuster.py -w ...` must become `python bucketbuster.py scan -w ...`.

## Provider Coverage

| Provider flag | Service | Included endpoint families |
| --- | --- | --- |
| `yandex` | Yandex Cloud | Storage and website endpoints |
| `vk` | VK Cloud | `vkcloud-storage.ru` endpoints |
| `selectel` | Selectel | S3 and `selstorage.ru` endpoints |
| `sber` | SberCloud | OBS and `s3.cloud.ru` endpoints |
| `aliyun` | Alibaba Cloud OSS | Selected China regions |
| `tencent` | Tencent Cloud COS | Selected China and Asia regions |
| `huawei` | Huawei Cloud OBS | Selected China regions |
| `baidu` | Baidu Cloud BOS | Selected China and Asia regions |
| `cmecloud` | China Mobile Cloud EOS | 30 regions from the supplied EOS tool |

Provider groups:

```bash
--providers russia   # yandex, vk, selectel, sber
--providers china    # aliyun, tencent, huawei, baidu, cmecloud
--providers all      # every supported provider
```

You can also provide a comma-separated list, for example:

```bash
python bucketbuster.py scan -w buckets.txt --providers aliyun,tencent
```

## Credentials

Each provider uses its own credentials. Keys for one provider are never reused
for another, and unrelated AWS profiles, instance metadata, or `.netrc` entries
are not used to authenticate requests.

| Provider | Authenticated API |
| --- | --- |
| `yandex`, `vk`, `selectel`, `cmecloud` | S3 Signature V4 through boto3 |
| `aliyun` | Native OSS V4 through oss2 |
| `tencent` | Native COS through cos-python-sdk-v5 |
| `huawei` | Native OBS through esdk-obs-python |
| `sber` | OBS for `obs.*.hc.sbercloud.ru`; S3 for `s3.cloud.ru` |
| `baidu` | Native BCE/BOS signing for regional BOS; S3 for `s3.*.bcebos.com` |

Set environment variables using the provider flag in uppercase:

```text
BUCKETBUSTER_<PROVIDER>_ACCESS_KEY_ID
BUCKETBUSTER_<PROVIDER>_ACCESS_KEY_SECRET
BUCKETBUSTER_<PROVIDER>_SESSION_TOKEN
BUCKETBUSTER_<PROVIDER>_ENDPOINT
BUCKETBUSTER_<PROVIDER>_REGION
```

For example, `BUCKETBUSTER_CMECLOUD_ACCESS_KEY_ID` and
`BUCKETBUSTER_CMECLOUD_ACCESS_KEY_SECRET`. CMECloud also accepts the standalone
tool's `EOS_ACCESS_KEY_ID`, `EOS_ACCESS_KEY_SECRET`, `EOS_SESSION_TOKEN`,
`EOS_ENDPOINT`, and `EOS_REGION` variables as lower-priority aliases.

For storage commands, explicit `--access-key-id`, `--access-key-secret`, and
optional `--session-token` override environment values per field. For scanning,
use provider-specific flags such as `--cmecloud-access-key-id` and
`--cmecloud-access-key-secret`; the same pattern works for every provider.
An incomplete key pair, or a token without a pair, is rejected.

Prefer environment variables: command-line secrets may appear in shell history
and process listings. Do not include actual credentials in reports or bug submissions.

## Storage Commands

Commands select exactly one `--provider`; they do not need a wordlist or probe
all regions. Common options may appear before or after the command, like the
supplied EOS tool:

```bash
python bucketbuster.py --provider cmecloud \
	--endpoint eos-beijing-1.cmecloud.cn --region beijing-1 list-buckets

python bucketbuster.py list-objects --provider cmecloud \
	--endpoint eos.ecso.hecd-1.cmecloud.cn --bucket example-company --key certificates/

python bucketbuster.py list-objects --provider cmecloud \
	--bucket example-company --key certificates/ --max-keys 100

python bucketbuster.py list-objects-all --provider cmecloud \
	--bucket example-company --prefix documents/

python bucketbuster.py download-bucket --provider cmecloud \
	--bucket example-company --prefix documents/ --output-dir ./authorized-downloads

python bucketbuster.py get-object --provider cmecloud \
	--bucket example-company --key documents/readme.txt --output ./readme.txt

python bucketbuster.py head-object --provider cmecloud \
	--bucket example-company --key documents/readme.txt

python bucketbuster.py presign --provider cmecloud \
	--bucket example-company --key documents/readme.txt --expires 600
```

| Command | Behavior and options |
| --- | --- |
| `list-buckets` | List account buckets; requires a credential pair and account-list permission. With no `--region` or `--endpoint`, every known region for the provider is tried and results are de-duplicated. |
| `list-objects` | One listing page; `--key` is a prefix, with `--marker`, `--max-keys`, and `--delimiter`. |
| `list-objects-all` | Automatically paginate; `--prefix`, `--delimiter`, and `--max-keys`. |
| `download-bucket` | Download every prefix-matching object over all pages; `--prefix`, `--max-keys`, `--output-dir`/`-o` (default: bucket name). |
| `get-object` | Download `--key`; `--output`/`-o` or a safe key-relative path under the current directory. `--stream` writes object bytes only to stdout. |
| `head-object` | Return metadata for `--key`. |
| `presign` | Print a signed GET URL; requires credentials. `--expires` defaults to 3600 seconds, range 1-604800. |

Except for `list-buckets`, all storage commands require `--bucket`. Reads can
be anonymous where the bucket permits them; supplied credentials enable access
only where their permissions allow it. Normal results are JSON; `presign`
prints the URL and `get-object --stream` emits bytes. Errors go to stderr and
return a nonzero exit code. A signed URL is a bearer credential: protect it.

Pass `--endpoint` (HTTPS API hostname, no bucket/path) and `--region` when needed.
Website/custom domains are not authenticated API endpoints. Defaults are
`ru-central1` (Yandex), `ru-msk` (VK), `ru-1` (Selectel), `ru-moscow-1` (Sber OBS),
`cn-hangzhou` (OSS), `ap-guangzhou` (COS), `cn-north-4` (OBS), `bj` (BOS),
and `beijing-1` (EOS). Use the provider's actual signing region for overridden
endpoints. Sber OBS and S3 keys may belong to different backends; they are not
interchangeable. Tencent bucket names must include the numeric APPID suffix,
for example `example-company-123456789`.

`--path-style` selects path addressing where supported; COS rejects it.
`--timeout` defaults to 30 seconds; `--delay` defaults to 0.12 seconds per API
request. Redirects are not followed to arbitrary hosts. Supply the correct
region/endpoint rather than relying on a region redirect.

SDK signing and command behavior are tested offline. Live service acceptance,
including the imported EOS region inventory and legacy Sber endpoints, still
requires verification against your authorized provider account.

## Scan Options

### Input and probing

| Option | Default | Description |
| --- | --- | --- |
| `-w`, `--wordlist PATH` | Required | File containing candidate bucket names, one per line. Blank lines and comments beginning with `#` are ignored. |
| `--providers VALUE` | `yandex,vk` | Comma-separated provider flags, or `all`, `russia`, or `china`. |
| `--dns` | Disabled | Perform a passive DNS check and skip hostnames that do not resolve. |
| `--resolvers` | System resolver | With `--dns`, query these resolvers instead: comma-separated IPs (`8.8.8.8,9.9.9.9`) or a file with one IP per line. |
| `-t`, `--threads N` | `12` | Number of concurrent bucket workers. |
| `--delay SECONDS` | `0.12` | Delay between HTTP requests. |
| `--timeout SECONDS` | `30` | Request timeout. |
| `--<provider>-region VALUE` | Provider endpoints | Limit this provider to a region. |
| `--<provider>-endpoint HOST` | Provider endpoints | Limit this provider to an explicit HTTPS API endpoint. |

Without an EOS region/endpoint override, `scan --providers cmecloud` probes
both addressing styles across the imported 30-region inventory. This adds up
to 60 endpoint attempts per candidate. The default provider set remains Yandex/VK.

### Download Filtering

| Option | Description |
| --- | --- |
| `--download-ext LIST` | Comma-separated extensions such as `.cer,.crt`. A leading dot is added when omitted. Requires `--download`. |
| `--download-name LIST` | Comma-separated case-insensitive name/path substrings or simple `*` wildcards. Requires `--download`. Exact names are also tried on discovered non-listable buckets. |

Download filters use OR logic. With no custom filters, scan downloads select
certificate-related files. `--download-all` ignores these filters. These flags
do not filter scan reports; `--match-*` options are not supported.

### Reports

| Option | Description |
| --- | --- |
| `-o`, `--output PATH` | Write a JSON report. Results are streamed during scanning. |
| `--csv PATH` | Write a CSV report. Results are streamed during scanning. |

### Downloads

| Option | Default | Description |
| --- | --- | --- |
| `--download` | Disabled | Download matching objects from public listings using unauthenticated HTTP GET requests. |
| `--download-all` | Disabled | With `--download`, attempt every object in each parsed public listing and ignore matching filters. |
| `--download-dir PATH` | `./downloads` | Root directory for downloaded objects. |
| `--allow-private-keys` | Disabled | Permit downloads of `.pfx`, `.p12`, `.key`, `.p8`, and `.pem` objects. Use only when explicitly authorized. |

`--download-all` requires `--download`. Downloads are limited to 25 MiB per
object, and empty responses or non-200 responses are not saved. Private-key
containers are blocked unless `--allow-private-keys` is explicitly supplied.

## Examples

Scan Russia/CIS providers with passive DNS checks:

```bash
python bucketbuster.py scan -w buckets.txt --providers russia --dns
```

Scan all supported providers and write both report formats:

```bash
python bucketbuster.py scan \
	--wordlist buckets.txt \
	--providers all \
	--dns \
	--output findings.json \
	--csv findings.csv
```

Download certificate files by extension:

```bash
python bucketbuster.py scan -w buckets.txt --download --download-ext .cer,.crt,.der
```

Match names and paths using substrings and simple wildcards:

```bash
python bucketbuster.py scan \
	-w buckets.txt \
	--download --download-name 'cryptopro,*keystore*,backups/*.sql'
```

Download only objects matching selected extensions:

```bash
python bucketbuster.py scan \
	-w buckets.txt \
	--providers aliyun,tencent \
	--download-ext .cer,.crt,.p7b \
	--download \
	--download-dir ./authorized-downloads
```

Download every object visible in a public listing. This intentionally ignores
all matching filters and should be used only on an approved test asset:

```bash
python bucketbuster.py scan -w buckets.txt --download --download-all
```

## Input and Output

Candidate input may be a bare bucket name, hostname, full storage URL, or
path-style URL. Names are normalized and validated before any DNS or HTTP
operation. Duplicate and invalid candidates are discarded.

JSON findings include provider, bucket, URL, HTTP status, listability, matched
files, all files discovered in a listing, DNS state, notes, a short listing
snippet, and downloaded local paths. CSV contains the main finding fields;
file lists are serialized as semicolon-separated values.

`access_mode` is `anonymous` or `authenticated`. `is_listable` describes the
listing response for that access mode; `publicly_listable` is true only for an
anonymous listing. Authenticated listings are reported separately and do not
drive recursive candidate discovery or scan downloads. Authenticated scan
reports include one listing page and indicate whether it was truncated; use
`list-objects-all` to retrieve all pages.

Downloads are organized below the selected directory by provider and bucket:

```text
downloads/
	yandex/
		example-company/
			certificates/client.cer
```

Scan object paths are sanitized before writing. Storage commands reject keys
that cannot map to a safe local path. Files are created exclusively: existing
files and symlink destinations are rejected rather than overwritten, and failed
partial files are removed. On systems with directory-descriptor support,
directory traversal uses no-follow handles; other systems use symlink checks.
Downloads are sequential and rate-limited. All download commands, including
streaming, retain the 25 MiB limit and default private-key block. Bucket downloads
skip known oversized/private-key objects; transfer errors abort with a nonzero
exit code. Already completed downloads remain on disk. A failed stdout stream
may already have emitted bytes and cannot be rolled back.

## Safety and Responsible Use

- Credentials use normal provider APIs and permissions; this tool does not
	bypass access controls.
- Public listing and object access may still expose sensitive information;
	treat findings as confidential and follow the authorization scope.
- The default scan can make requests to many provider endpoints. Set a
	conservative `--threads` value and increase `--delay` when required by a
	program or provider policy.
- Do not use `--download`, `download-bucket`, `get-object`, `presign`, or `--allow-private-keys` unless
	the authorization explicitly covers the relevant objects and data handling.
- Stop testing and notify the asset owner according to the applicable
	disclosure process when sensitive material is found.

## License

BucketBuster is released under the [BSD 2-Clause License](LICENSE).
